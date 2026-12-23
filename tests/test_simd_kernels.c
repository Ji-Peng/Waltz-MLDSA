/*
 * Differential tests comparing SIMD kernels against pure portable
 * references on random and edge-case inputs. Runs on both x86-64 and
 * AArch64 without requiring the C++ TinyOT backend.
 */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bool/tinyot.h"
#include "fips204.h"
#include "net.h"
#include "offline/gf.h"
#include "offline/internal.h"

extern void tpc_test_gmw_pack_bits(uint8_t *dst, const uint8_t *bits,
                                   size_t n);
extern void tpc_test_gmw_xor_bytes(uint8_t *dst, const uint8_t *a,
                                   const uint8_t *b, size_t n);
extern void tpc_test_gmw_xor_bytes_const(uint8_t *dst, const uint8_t *a,
                                         const uint8_t *b, uint8_t cval,
                                         size_t n);
extern void tpc_test_gmw_xor_gf128(tpc_gf128_t *dst, const tpc_gf128_t *a,
                                   const tpc_gf128_t *b, size_t n);
extern void tpc_test_gmw_xor_gf128_const(tpc_gf128_t *dst,
                                         const tpc_gf128_t *a,
                                         const tpc_gf128_t *b,
                                         tpc_gf128_t cval, size_t n);
extern void tpc_test_gmw_eval_and_p0(
    uint8_t *out_bit, tpc_gf128_t *out_mac, tpc_gf128_t *out_key,
    const uint8_t *d_open, const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n);
extern void tpc_test_gmw_eval_and_p1(
    uint8_t *out_bit, tpc_gf128_t *out_mac, tpc_gf128_t *out_key,
    const uint8_t *d_open, const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n,
    tpc_gf128_t delta);

extern uint32_t tpc_test_tbl_pack_bits_l(const uint8_t *bits,
                                         unsigned int l);
extern void tpc_test_tbl_row_checks_dot_all(
    const tpc_off_t *o, size_t M, unsigned int l, const tpc_gf_t chi[32],
    const tpc_gf_t *sc, const tpc_abits_t *rows, tpc_gf_t *S, tpc_gf_t *Y,
    tpc_gf_t *qpad);
extern int tpc_test_tbl_streaming_row_open(
    tpc_off_t *o, const uint8_t ctx[OFF_CTX_LEN], size_t g, unsigned int l,
    unsigned int lB, const uint32_t *pi, const aw_t *Tlo, const aw_t *E,
    const tpc_abits_t *rows, uint32_t *e_open, uint16_t *d_open);
extern void tpc_test_tbl_assemble_tables(
    const tpc_off_t *o, size_t g, unsigned int l, size_t D,
    const uint32_t *pi, const tpc_abits_t *rows, const tpc_gf_t *sc,
    const aw_t *Tlo, const aw_t *Thi, const tpc_abits_t *kbit,
    const uint32_t *e_open, const uint16_t *d_open, tpc_block128_t *out);
extern void tpc_test_tbl_auth_row_products(const tpc_off_t *o, size_t M,
                                           unsigned int l, unsigned int lB,
                                           const uint8_t *rbuf,
                                           const uint32_t *cme,
                                           const tpc_abits_t *rows,
                                           tpc_gf_t *sc);

extern void tpc_test_link_combine_idx(uint16_t *out, const uint16_t *vals,
                                      const uint16_t *msk,
                                      const uint32_t *idx, size_t cnt,
                                      uint16_t nm);
extern void tpc_test_link_zk_eval_prover(
    tpc_off_t *o, const tpc_abits_t *cot, uint8_t *corr, tpc_gf_t *a0,
    tpc_gf_t *a1, const uint32_t *all_idx,
    const size_t idx_off[TPC_OFF_LINK_CHECKS + 1U], const tpc_abits_t *xb,
    const uint16_t *xv, const tpc_abits_t *rb, const uint16_t *rv,
    const uint16_t *X, tpc_gf_t *zero);
extern int tpc_test_link_zk_eval_verifier(
    const tpc_off_t *o, size_t m, const uint32_t *all_idx,
    const size_t idx_off[TPC_OFF_LINK_CHECKS + 1U], const tpc_abits_t *xb,
    const tpc_abits_t *rb, const tpc_abits_t *cot, const uint8_t *corr,
    const uint16_t *X, tpc_gf_t r, tpc_gf_t *zero, tpc_gf_t *w_sum_out);
extern void tpc_test_grcom_accum8_chunk(
    uint16_t *acc, uint16_t *acc_bits, size_t m, size_t woff, size_t cnt,
    uint8_t gbuf[8][16U * TPC_SHAKE128_RATE], unsigned int base);

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            exit(1);                                                  \
        }                                                             \
    } while (0)

static uint64_t rng_state = 0xD1B54A32D192ED03ULL;

static uint64_t rnd64(void)
{
    uint64_t z;
    rng_state += 0x9E3779B97F4A7C15ULL;
    z = rng_state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static tpc_gf_t rnd_f128(void)
{
    tpc_gf_t r;
    r.lo = rnd64();
    r.hi = rnd64();
    return r;
}

static tpc_gf_t rnd_f68(void)
{
    tpc_gf_t r;
    r.lo = rnd64();
    r.hi = rnd64() & TPC_F68_HI_MASK;
    return r;
}

/* Pure bit-serial 64x64 carry-less multiply reference. */
static void ref_clmul64(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi)
{
    uint64_t l = 0U;
    uint64_t h = 0U;
    unsigned int i;
    for (i = 0U; i < 64U; i++) {
        if ((b >> i) & 1U) {
            l ^= a << i;
            if (i != 0U) {
                h ^= a >> (64U - i);
            }
        }
    }
    *lo = l;
    *hi = h;
}

/* Pure bit-serial field multiplication modulo x^deg + poly. */
static tpc_gf_t ref_gf_mul(tpc_gf_t a, tpc_gf_t b, unsigned int deg,
                           tpc_gf_t poly)
{
    tpc_gf_t r = {0U, 0U};
    unsigned int i;
    for (i = deg; i-- > 0U;) {
        uint64_t top =
            (deg == 128U) ? (r.hi >> 63) : ((r.hi >> (deg - 65U)) & 1U);
        r.hi = (r.hi << 1) | (r.lo >> 63);
        r.lo <<= 1;
        if (deg < 128U) {
            r.hi &= (1ULL << (deg - 64U)) - 1U;
        }
        if (top) {
            r.lo ^= poly.lo;
            r.hi ^= poly.hi;
        }
        if ((i < 64U ? (b.lo >> i) : (b.hi >> (i - 64U))) & 1U) {
            r.lo ^= a.lo;
            r.hi ^= a.hi;
        }
    }
    return r;
}

static tpc_gf_t ref_f128_horner(const tpc_gf_t *v, size_t cnt, tpc_gf_t r)
{
    const tpc_gf_t p128 = {0x87ULL, 0ULL};
    tpc_gf_t acc = {0U, 0U};
    size_t g;
    for (g = cnt; g-- > 0U;) {
        tpc_gf_t s = {acc.lo ^ v[g].lo, acc.hi ^ v[g].hi};
        acc = ref_gf_mul(s, r, 128U, p128);
    }
    return acc;
}

static void test_gf_kernels(void)
{
    const tpc_gf_t p68 = {(1ULL << 9) | 1ULL, 0ULL};
    const tpc_gf_t p128 = {0x87ULL, 0ULL};
    static const uint64_t edge64[] = {0ULL,
                                      1ULL,
                                      2ULL,
                                      0x87ULL,
                                      0x8000000000000000ULL,
                                      0xFFFFFFFFFFFFFFFFULL,
                                      0x5555555555555555ULL,
                                      0xAAAAAAAAAAAAAAAAULL};
    static const size_t horner_lens[] = {
        0U,  1U,  2U,  3U,  4U,  5U,  7U,  8U,  9U,  15U, 16U, 17U,  23U,
        24U, 25U, 31U, 32U, 33U, 47U, 48U, 49U, 63U, 64U, 65U, 100U, 257U};
    static const size_t pow_exps[] = {0U,  1U,  2U,  3U,  7U,   8U,
                                      15U, 16U, 17U, 63U, 100U, 1023U};
    size_t i;
    size_t j;
    size_t k;

    for (i = 0U; i < sizeof(edge64) / sizeof(edge64[0]); i++) {
        for (j = 0U; j < sizeof(edge64) / sizeof(edge64[0]); j++) {
            uint64_t gl;
            uint64_t gh;
            uint64_t rl;
            uint64_t rh;
            tpc_clmul64(edge64[i], edge64[j], &gl, &gh);
            ref_clmul64(edge64[i], edge64[j], &rl, &rh);
            CHECK(gl == rl && gh == rh, "clmul64 edge case mismatch");
        }
    }

    for (k = 0U; k < 5000U; k++) {
        uint64_t a = rnd64();
        uint64_t b = rnd64();
        uint64_t gl;
        uint64_t gh;
        uint64_t rl;
        uint64_t rh;
        tpc_clmul64(a, b, &gl, &gh);
        ref_clmul64(a, b, &rl, &rh);
        CHECK(gl == rl && gh == rh, "clmul64 random mismatch");
    }

    for (k = 0U; k < 5000U; k++) {
        tpc_gf_t a68 = rnd_f68();
        tpc_gf_t b68 = rnd_f68();
        tpc_gf_t g68 = tpc_f68_mul(a68, b68);
        tpc_gf_t r68 = ref_gf_mul(a68, b68, 68U, p68);
        tpc_gf_t a = rnd_f128();
        tpc_gf_t b = rnd_f128();
        tpc_gf_t c = rnd_f128();
        tpc_gf_t d = rnd_f128();
        tpc_gf_t g128 = tpc_f128_mul(a, b);
        tpc_gf_t r128 = ref_gf_mul(a, b, 128U, p128);
        tpc_gf_t gma = tpc_f128_mul_add(a, b, c, d);
        tpc_gf_t rcd = ref_gf_mul(c, d, 128U, p128);
        tpc_gf_t rma = {r128.lo ^ rcd.lo, r128.hi ^ rcd.hi};
        CHECK(g68.lo == r68.lo && g68.hi == r68.hi, "f68_mul mismatch");
        CHECK(g128.lo == r128.lo && g128.hi == r128.hi,
              "f128_mul mismatch");
        CHECK(gma.lo == rma.lo && gma.hi == rma.hi,
              "f128_mul_add mismatch");
    }

    /* Multi-term unreduced accumulators for F68 and F128. */
    for (k = 0U; k < 200U; k++) {
        size_t terms = 1U + (size_t)(rnd64() % 48U);
        tpc_f68_acc_t acc68;
        tpc_f128_acc_t acc128;
        tpc_gf_t ref68 = {0U, 0U};
        tpc_gf_t ref128 = {0U, 0U};
        tpc_gf_t got68;
        tpc_gf_t got128;
        tpc_f68_acc_zero(&acc68);
        tpc_f128_acc_zero(&acc128);
        for (i = 0U; i < terms; i++) {
            tpc_gf_t x68 = rnd_f68();
            tpc_gf_t y68 = rnd_f68();
            tpc_gf_t p_68 = ref_gf_mul(x68, y68, 68U, p68);
            tpc_gf_t x128 = rnd_f128();
            tpc_gf_t y128 = rnd_f128();
            tpc_gf_t p_128 = ref_gf_mul(x128, y128, 128U, p128);
            tpc_f68_mul_acc(&acc68, x68, y68);
            ref68.lo ^= p_68.lo;
            ref68.hi ^= p_68.hi;
            tpc_f128_mul_acc(&acc128, x128, y128);
            ref128.lo ^= p_128.lo;
            ref128.hi ^= p_128.hi;
        }
        got68 = tpc_f68_reduce(&acc68);
        got128 = tpc_f128_reduce(&acc128);
        CHECK(got68.lo == ref68.lo && got68.hi == ref68.hi,
              "f68_mul_acc/reduce mismatch");
        CHECK(got128.lo == ref128.lo && got128.hi == ref128.hi,
              "f128_mul_acc/reduce mismatch");
    }

    /* Exponentiation in F128. */
    for (i = 0U; i < sizeof(pow_exps) / sizeof(pow_exps[0]); i++) {
        tpc_gf_t base = rnd_f128();
        tpc_gf_t got = tpc_f128_pow(base, pow_exps[i]);
        tpc_gf_t ref = {1ULL, 0ULL};
        for (j = 0U; j < pow_exps[i]; j++) {
            ref = ref_gf_mul(ref, base, 128U, p128);
        }
        CHECK(got.lo == ref.lo && got.hi == ref.hi, "f128_pow mismatch");
    }

    /* Horner evaluation across short, exact-block, and long lengths. */
    {
        tpc_gf_t vec[260];
        tpc_gf_t rvals[4];
        rvals[0].lo = 0ULL;
        rvals[0].hi = 0ULL;
        rvals[1].lo = 1ULL;
        rvals[1].hi = 0ULL;
        rvals[2].lo = 0ULL;
        rvals[2].hi = 0x8000000000000000ULL;
        rvals[3] = rnd_f128();
        for (i = 0U; i < 260U; i++) {
            vec[i] = rnd_f128();
        }
        for (j = 0U; j < 4U; j++) {
            for (i = 0U; i < sizeof(horner_lens) / sizeof(horner_lens[0]);
                 i++) {
                size_t len = horner_lens[i];
                tpc_gf_t got = tpc_f128_horner(vec, len, rvals[j]);
                tpc_gf_t ref = ref_f128_horner(vec, len, rvals[j]);
                CHECK(got.lo == ref.lo && got.hi == ref.hi,
                      "f128_horner mismatch");
            }
        }
    }

    /* Batch F68 mul_acc across unroll-boundary lengths. */
    {
        static const size_t f68_lens[] = {0U,  1U,  2U,  3U,  4U,  5U,
                                          7U,  8U,  9U,  15U, 16U, 17U,
                                          31U, 33U, 64U, 65U};
        tpc_gf_t fa[70];
        tpc_gf_t fb[70];
        for (i = 0U; i < 70U; i++) {
            fa[i] = rnd_f68();
            fb[i] = rnd_f68();
        }
        for (i = 0U; i < sizeof(f68_lens) / sizeof(f68_lens[0]); i++) {
            size_t len = f68_lens[i];
            tpc_f68_acc_t acc;
            tpc_gf_t got;
            tpc_gf_t ref = {0U, 0U};
            tpc_f68_acc_zero(&acc);
            /* Also test accumulating onto a non-zero initial state. */
            if ((i & 1U) != 0U) {
                tpc_gf_t x0 = rnd_f68();
                tpc_gf_t y0 = rnd_f68();
                tpc_f68_mul_acc(&acc, x0, y0);
                ref = ref_gf_mul(x0, y0, 68U, p68);
            }
            tpc_f68_mul_acc_batch(&acc, fa, fb, len);
            for (j = 0U; j < len; j++) {
                tpc_gf_t p_68 = ref_gf_mul(fa[j], fb[j], 68U, p68);
                ref.lo ^= p_68.lo;
                ref.hi ^= p_68.hi;
            }
            got = tpc_f68_reduce(&acc);
            CHECK(got.lo == ref.lo && got.hi == ref.hi,
                  "f68_mul_acc_batch mismatch");
        }
    }

    /* Batch GF(2^128) mul and mul_add across unroll-boundary lengths. */
    {
        static const size_t batch_lens[] = {
            0U, 1U, 2U, 3U, 4U, 5U, 7U, 8U, 9U, 15U, 16U, 17U, 31U, 33U};
        tpc_gf_t ba[40];
        tpc_gf_t bb[40];
        tpc_gf_t bc[40];
        tpc_gf_t bd[40];
        tpc_gf_t bout[40];
        for (i = 0U; i < 40U; i++) {
            ba[i] = rnd_f128();
            bb[i] = rnd_f128();
            bc[i] = rnd_f128();
            bd[i] = rnd_f128();
        }
        for (i = 0U; i < sizeof(batch_lens) / sizeof(batch_lens[0]); i++) {
            size_t len = batch_lens[i];
            memset(bout, 0xA5, sizeof(bout));
            tpc_f128_mul_batch(bout, ba, bb, len);
            for (j = 0U; j < len; j++) {
                tpc_gf_t ref = ref_gf_mul(ba[j], bb[j], 128U, p128);
                CHECK(bout[j].lo == ref.lo && bout[j].hi == ref.hi,
                      "f128_mul_batch mismatch");
            }
            memset(bout, 0x5A, sizeof(bout));
            tpc_f128_mul_add_batch(bout, ba, bb, bc, bd, len);
            for (j = 0U; j < len; j++) {
                tpc_gf_t r1 = ref_gf_mul(ba[j], bb[j], 128U, p128);
                tpc_gf_t r2 = ref_gf_mul(bc[j], bd[j], 128U, p128);
                CHECK(bout[j].lo == (r1.lo ^ r2.lo) &&
                          bout[j].hi == (r1.hi ^ r2.hi),
                      "f128_mul_add_batch mismatch");
            }
        }
    }

#if defined(TPC_GF_HAVE_VPCLMUL)
    printf("gf kernels [x86 VPCLMUL]: PASS\n");
#elif defined(TPC_GF_HAVE_CLMUL)
    printf("gf kernels [x86 PCLMUL]: PASS\n");
#elif defined(TPC_GF_HAVE_PMULL)
    printf("gf kernels [AArch64 PMULL]: PASS\n");
#else
    printf("gf kernels [portable]: PASS\n");
#endif
}

static void test_gmw_kernels(void)
{
    static const size_t lens[] = {0U,  1U,  2U,  3U,  4U,   5U,   6U,
                                  7U,  8U,  9U,  12U, 15U,  16U,  17U,
                                  20U, 31U, 32U, 33U, 47U,  48U,  62U,
                                  63U, 64U, 65U, 95U, 128U, 130U, 137U};
    uint8_t bits[160];
    uint8_t packed_got[32];
    uint8_t packed_ref[32];
    uint8_t a8[160];
    uint8_t b8[160];
    uint8_t d8_got[160];
    uint8_t d8_ref[160];
    tpc_gf128_t a128[160];
    tpc_gf128_t b128[160];
    tpc_gf128_t c128[160];
    tpc_gf128_t ak128[160];
    tpc_gf128_t bk128[160];
    tpc_gf128_t ck128[160];
    tpc_gf128_t om_got[160];
    tpc_gf128_t om_ref[160];
    tpc_gf128_t ok_got[160];
    tpc_gf128_t ok_ref[160];
    uint8_t d_open[160];
    uint8_t e_open[160];
    uint8_t ta_b[160];
    uint8_t tb_b[160];
    uint8_t tc_b[160];
    uint8_t ob_got[160];
    uint8_t ob_ref[160];
    size_t li;
    size_t i;

    for (li = 0U; li < sizeof(lens) / sizeof(lens[0]); li++) {
        const size_t n = lens[li];
        const size_t nb = (n + 7U) / 8U;
        const uint8_t cbyte = (uint8_t)(rnd64() & 0xFFU);
        tpc_gf128_t cval;
        tpc_gf128_t delta;
        cval.w[0] = rnd64();
        cval.w[1] = rnd64();
        delta.w[0] = rnd64() | 1ULL;
        delta.w[1] = rnd64();

        for (i = 0U; i < n; i++) {
            /* Test pack_bits with noisy upper bits too (must mask bit 0).
             */
            bits[i] = (uint8_t)(rnd64() & 0xFFU);
            a8[i] = (uint8_t)(rnd64() & 0xFFU);
            b8[i] = (uint8_t)(rnd64() & 0xFFU);
            d_open[i] = (uint8_t)(rnd64() & 1U);
            e_open[i] = (uint8_t)(rnd64() & 1U);
            ta_b[i] = (uint8_t)(rnd64() & 1U);
            tb_b[i] = (uint8_t)(rnd64() & 1U);
            tc_b[i] = (uint8_t)(rnd64() & 1U);
            a128[i].w[0] = rnd64();
            a128[i].w[1] = rnd64();
            b128[i].w[0] = rnd64();
            b128[i].w[1] = rnd64();
            c128[i].w[0] = rnd64();
            c128[i].w[1] = rnd64();
            ak128[i].w[0] = rnd64();
            ak128[i].w[1] = rnd64();
            bk128[i].w[0] = rnd64();
            bk128[i].w[1] = rnd64();
            ck128[i].w[0] = rnd64();
            ck128[i].w[1] = rnd64();
        }

        /* pack_bits */
        memset(packed_got, 0xA5, sizeof(packed_got));
        memset(packed_ref, 0xA5, sizeof(packed_ref));
        if (nb > 0U) {
            memset(packed_ref, 0, nb);
            for (i = 0U; i < n; i++) {
                packed_ref[i >> 3] =
                    (uint8_t)(packed_ref[i >> 3] |
                              ((bits[i] & 1U) << (i & 7U)));
            }
        }
        tpc_test_gmw_pack_bits(packed_got, bits, n);
        CHECK(memcmp(packed_got, packed_ref, sizeof(packed_got)) == 0,
              "gmw pack_bits mismatch");

        /* xor_bytes_vec */
        for (i = 0U; i < n; i++) {
            d8_ref[i] = (uint8_t)(a8[i] ^ b8[i]);
        }
        tpc_test_gmw_xor_bytes(d8_got, a8, b8, n);
        if (n > 0U) {
            CHECK(memcmp(d8_got, d8_ref, n) == 0,
                  "gmw xor_bytes_vec mismatch");
        }

        /* xor_bytes_const_vec */
        for (i = 0U; i < n; i++) {
            d8_ref[i] = (uint8_t)(a8[i] ^ b8[i] ^ cbyte);
        }
        tpc_test_gmw_xor_bytes_const(d8_got, a8, b8, cbyte, n);
        if (n > 0U) {
            CHECK(memcmp(d8_got, d8_ref, n) == 0,
                  "gmw xor_bytes_const_vec mismatch");
        }

        /* xor_gf128_vec */
        for (i = 0U; i < n; i++) {
            om_ref[i].w[0] = a128[i].w[0] ^ b128[i].w[0];
            om_ref[i].w[1] = a128[i].w[1] ^ b128[i].w[1];
        }
        tpc_test_gmw_xor_gf128(om_got, a128, b128, n);
        if (n > 0U) {
            CHECK(memcmp(om_got, om_ref, n * sizeof(tpc_gf128_t)) == 0,
                  "gmw xor_gf128_vec mismatch");
        }

        /* xor_gf128_const_vec */
        for (i = 0U; i < n; i++) {
            om_ref[i].w[0] = a128[i].w[0] ^ b128[i].w[0] ^ cval.w[0];
            om_ref[i].w[1] = a128[i].w[1] ^ b128[i].w[1] ^ cval.w[1];
        }
        tpc_test_gmw_xor_gf128_const(om_got, a128, b128, cval, n);
        if (n > 0U) {
            CHECK(memcmp(om_got, om_ref, n * sizeof(tpc_gf128_t)) == 0,
                  "gmw xor_gf128_const_vec mismatch");
        }

        /* eval_and_finish_p0 */
        for (i = 0U; i < n; i++) {
            uint8_t d = d_open[i];
            uint8_t e = e_open[i];
            uint64_t dm = 0ULL - (uint64_t)d;
            uint64_t em = 0ULL - (uint64_t)e;
            ob_ref[i] = (uint8_t)(tc_b[i] ^ (d & tb_b[i]) ^ (e & ta_b[i]) ^
                                  (d & e));
            om_ref[i].w[0] =
                c128[i].w[0] ^ (dm & b128[i].w[0]) ^ (em & a128[i].w[0]);
            om_ref[i].w[1] =
                c128[i].w[1] ^ (dm & b128[i].w[1]) ^ (em & a128[i].w[1]);
            ok_ref[i].w[0] = ck128[i].w[0] ^ (dm & bk128[i].w[0]) ^
                             (em & ak128[i].w[0]);
            ok_ref[i].w[1] = ck128[i].w[1] ^ (dm & bk128[i].w[1]) ^
                             (em & ak128[i].w[1]);
        }
        tpc_test_gmw_eval_and_p0(ob_got, om_got, ok_got, d_open, e_open,
                                 ta_b, a128, ak128, tb_b, b128, bk128,
                                 tc_b, c128, ck128, n);
        if (n > 0U) {
            CHECK(memcmp(ob_got, ob_ref, n) == 0,
                  "gmw eval_and_finish_p0 bit mismatch");
            CHECK(memcmp(om_got, om_ref, n * sizeof(tpc_gf128_t)) == 0,
                  "gmw eval_and_finish_p0 mac mismatch");
            CHECK(memcmp(ok_got, ok_ref, n * sizeof(tpc_gf128_t)) == 0,
                  "gmw eval_and_finish_p0 key mismatch");
        }

        /* eval_and_finish_p1 */
        for (i = 0U; i < n; i++) {
            uint8_t d = d_open[i];
            uint8_t e = e_open[i];
            uint64_t dm = 0ULL - (uint64_t)d;
            uint64_t em = 0ULL - (uint64_t)e;
            uint64_t dem = dm & em;
            ob_ref[i] = (uint8_t)(tc_b[i] ^ (d & tb_b[i]) ^ (e & ta_b[i]));
            om_ref[i].w[0] =
                c128[i].w[0] ^ (dm & b128[i].w[0]) ^ (em & a128[i].w[0]);
            om_ref[i].w[1] =
                c128[i].w[1] ^ (dm & b128[i].w[1]) ^ (em & a128[i].w[1]);
            ok_ref[i].w[0] = ck128[i].w[0] ^ (dm & bk128[i].w[0]) ^
                             (em & ak128[i].w[0]) ^ (dem & delta.w[0]);
            ok_ref[i].w[1] = ck128[i].w[1] ^ (dm & bk128[i].w[1]) ^
                             (em & ak128[i].w[1]) ^ (dem & delta.w[1]);
        }
        tpc_test_gmw_eval_and_p1(ob_got, om_got, ok_got, d_open, e_open,
                                 ta_b, a128, ak128, tb_b, b128, bk128,
                                 tc_b, c128, ck128, n, delta);
        if (n > 0U) {
            CHECK(memcmp(ob_got, ob_ref, n) == 0,
                  "gmw eval_and_finish_p1 bit mismatch");
            CHECK(memcmp(om_got, om_ref, n * sizeof(tpc_gf128_t)) == 0,
                  "gmw eval_and_finish_p1 mac mismatch");
            CHECK(memcmp(ok_got, ok_ref, n * sizeof(tpc_gf128_t)) == 0,
                  "gmw eval_and_finish_p1 key mismatch");
        }
    }
    printf("gmw kernels: PASS\n");
}

typedef struct {
    tpc_off_t *o;
    const uint8_t *ctx;
    size_t g;
    unsigned int l;
    unsigned int lB;
    const uint32_t *pi;
    const aw_t *Tlo;
    const aw_t *E;
    const tpc_abits_t *rows;
    uint32_t *e_open;
    uint16_t *d_open;
    int rc;
} tbl_open_arg_t;

static void *tbl_open_worker(void *p)
{
    tbl_open_arg_t *a = (tbl_open_arg_t *)p;
    a->rc = tpc_test_tbl_streaming_row_open(a->o, a->ctx, a->g, a->l,
                                            a->lB, a->pi, a->Tlo, a->E,
                                            a->rows, a->e_open, a->d_open);
    return NULL;
}

static tpc_gf_t ref_trunc68(tpc_gf_t s)
{
    tpc_gf_t r;
    r.lo = (s.lo >> 1) | (s.hi << 63);
    r.hi = (s.hi >> 1) & TPC_F68_HI_MASK;
    return r;
}

static void make_auth_pair(tpc_gf_t d0, tpc_gf_t d1, uint8_t b0,
                           uint8_t b1, aw_t *w0, aw_t *w1)
{
    tpc_gf_t k0 = rnd_f128();
    tpc_gf_t k1 = rnd_f128();
    w0->bit = b0;
    w0->key = k0;
    w0->mac = tpc_gf_xor(k1, tpc_gf_sel(b0, d1));
    w1->bit = b1;
    w1->key = k1;
    w1->mac = tpc_gf_xor(k0, tpc_gf_sel(b1, d0));
}

static void test_table_kernels(void)
{
    static const uint32_t code_rows[16] = {
        0x00009bbU, 0x0001acdU, 0x0003c21U, 0x00071f9U,
        0x000ea49U, 0x001dd29U, 0x003b3e9U, 0x0076e69U,
        0x00ed569U, 0x01da369U, 0x03b4f69U, 0x0769769U,
        0x0ed2769U, 0x1da4769U, 0x3b48769U, 0x7690769U};
    static const unsigned int ls[2] = {16U, 32U};
    const tpc_gf_t p68 = {(1ULL << 9) | 1ULL, 0ULL};
    size_t li;

    /* pack_bits_l */
    for (li = 0U; li < 2U; li++) {
        unsigned int l = ls[li];
        size_t t;
        for (t = 0U; t < 200U; t++) {
            uint8_t bits[32];
            uint32_t ref = 0U;
            unsigned int j;
            for (j = 0U; j < l; j++) {
                bits[j] = (uint8_t)(rnd64() & 0xFFU);
                ref |= (uint32_t)(bits[j] & 1U) << j;
            }
            CHECK(tpc_test_tbl_pack_bits_l(bits, l) == ref,
                  "table pack_bits_l mismatch");
        }
    }

    /* row_checks_dot_all, auth_row_products, assemble_tables,
     * streaming_row_open for both l = 16 and l = 32. */
    for (li = 0U; li < 2U; li++) {
        const unsigned int l = ls[li];
        const unsigned int lB = l / 8U;
        const size_t g = 4U;
        const size_t D = (size_t)16U * l;
        const size_t M = g * TPC_OFF_CODE_LEN;
        const size_t n_rows_bits = M * (2U * l + 1U);
        tpc_off_t o0;
        tpc_off_t o1;
        tpc_abits_t rows0;
        tpc_abits_t rows1;
        tpc_abits_t kbit;
        tpc_gf_t chi[32];
        tpc_gf_t *sc = (tpc_gf_t *)malloc(M * l * sizeof(tpc_gf_t));
        tpc_gf_t *sc_ref = (tpc_gf_t *)malloc(M * l * sizeof(tpc_gf_t));
        tpc_gf_t *S_got = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
        tpc_gf_t *Y_got = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
        tpc_gf_t *q_got = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
        tpc_gf_t *S_ref = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
        tpc_gf_t *Y_ref = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
        tpc_gf_t *q_ref = (tpc_gf_t *)malloc(M * sizeof(tpc_gf_t));
        uint8_t *rbuf = (uint8_t *)malloc(M * lB);
        uint32_t *cme = (uint32_t *)malloc(M * sizeof(uint32_t));
        uint32_t *pi = (uint32_t *)malloc(M * sizeof(uint32_t));
        uint32_t *e_open0 = (uint32_t *)malloc(M * sizeof(uint32_t));
        uint32_t *e_open1 = (uint32_t *)malloc(M * sizeof(uint32_t));
        uint16_t *d_open0 = (uint16_t *)malloc(g * sizeof(uint16_t));
        uint16_t *d_open1 = (uint16_t *)malloc(g * sizeof(uint16_t));
        aw_t *Tlo0 = (aw_t *)malloc(g * l * sizeof(aw_t));
        aw_t *Tlo1 = (aw_t *)malloc(g * l * sizeof(aw_t));
        aw_t *Thi = (aw_t *)malloc(g * 16U * sizeof(aw_t));
        aw_t *E0 = (aw_t *)malloc(g * 16U * sizeof(aw_t));
        aw_t *E1 = (aw_t *)malloc(g * 16U * sizeof(aw_t));
        tpc_block128_t *tab_got =
            (tpc_block128_t *)malloc(g * D * sizeof(tpc_block128_t));
        tpc_block128_t *tab_ref =
            (tpc_block128_t *)malloc(g * D * sizeof(tpc_block128_t));
        size_t i;
        size_t rho;
        unsigned int j;

        CHECK(sc && sc_ref && S_got && Y_got && q_got && S_ref && Y_ref &&
                  q_ref && rbuf && cme && pi && e_open0 && e_open1 &&
                  d_open0 && d_open1 && Tlo0 && Tlo1 && Thi && E0 && E1 &&
                  tab_got && tab_ref,
              "alloc");
        memset(&o0, 0, sizeof(o0));
        memset(&o1, 0, sizeof(o1));
        o0.id = 0U;
        o1.id = 1U;
        o0.delta = rnd_f128();
        o0.delta.lo |= 1ULL;
        o1.delta = rnd_f128();
        o1.delta.lo |= 1ULL;
        CHECK(tpc_abits_alloc(&rows0, n_rows_bits) == 0, "alloc rows0");
        CHECK(tpc_abits_alloc(&rows1, n_rows_bits) == 0, "alloc rows1");
        CHECK(tpc_abits_alloc(&kbit, g) == 0, "alloc kbit");

        for (i = 0U; i < n_rows_bits; i++) {
            aw_t w0;
            aw_t w1;
            make_auth_pair(o0.delta, o1.delta, (uint8_t)(rnd64() & 1U),
                           (uint8_t)(rnd64() & 1U), &w0, &w1);
            aw_put(&rows0, i, w0);
            aw_put(&rows1, i, w1);
        }
        for (i = 0U; i < g; i++) {
            kbit.bit[i] = (uint8_t)(rnd64() & 1U);
            kbit.mac[i].w[0] = rnd64();
            kbit.mac[i].w[1] = rnd64();
            kbit.key[i].w[0] = rnd64();
            kbit.key[i].w[1] = rnd64();
        }
        for (i = 0U; i < g * l; i++) {
            make_auth_pair(o0.delta, o1.delta, (uint8_t)(rnd64() & 1U),
                           (uint8_t)(rnd64() & 1U), &Tlo0[i], &Tlo1[i]);
        }
        for (i = 0U; i < g * 16U; i++) {
            make_auth_pair(o0.delta, o1.delta, (uint8_t)(rnd64() & 1U),
                           (uint8_t)(rnd64() & 1U), &E0[i], &E1[i]);
            Thi[i].bit = (uint8_t)(rnd64() & 1U);
            Thi[i].mac = rnd_f128();
            Thi[i].key = rnd_f128();
        }
        for (i = 0U; i < M; i++) {
            pi[i] = (uint32_t)((i * 37U + 5U) % M);
            cme[i] = (uint32_t)rnd64();
            for (j = 0U; j < lB; j++) {
                rbuf[i * lB + j] = (uint8_t)(rnd64() & 0xFFU);
            }
            q_got[i] = q_ref[i] = rnd_f68();
        }
        for (j = 0U; j < l; j++) {
            chi[j] = rnd_f68();
        }

        /* 1. auth_row_products */
        tpc_test_tbl_auth_row_products(&o0, M, l, lB, rbuf, cme, &rows0,
                                       sc);
        for (rho = 0U; rho < M; rho++) {
            uint32_t mask = 0U;
            for (j = 0U; j < lB; j++) {
                mask |= (uint32_t)rbuf[rho * lB + j] << (8U * j);
            }
            mask ^= cme[rho];
            for (j = 0U; j < l; j++) {
                size_t idx = M + (M + rho) * l + j;
                tpc_gf_t mk = tpc_gf_xor(gf_load(&rows0.mac[idx]),
                                         gf_load(&rows0.key[idx]));
                sc_ref[rho * l + j] =
                    tpc_gf_xor(mk, tpc_gf_sel((mask >> j) & 1U, o0.delta));
            }
        }
        CHECK(memcmp(sc, sc_ref, M * l * sizeof(tpc_gf_t)) == 0,
              "table auth_row_products mismatch");

        /* 2. row_checks_dot_all */
        tpc_test_tbl_row_checks_dot_all(&o0, M, l, chi, sc, &rows0, S_got,
                                        Y_got, q_got);
        for (rho = 0U; rho < M; rho++) {
            tpc_gf_t s_acc = {0U, 0U};
            tpc_gf_t y_acc = {0U, 0U};
            for (j = 0U; j < l; j++) {
                tpc_gf_t tz = ref_trunc68(sc[rho * l + j]);
                tpc_gf_t ty = ref_trunc68(
                    aw_sigma(&o0, aw_get(&rows0, M + rho * l + j)));
                tpc_gf_t pz = ref_gf_mul(chi[j], tz, 68U, p68);
                tpc_gf_t py = ref_gf_mul(chi[j], ty, 68U, p68);
                s_acc = tpc_gf_xor(s_acc, pz);
                y_acc = tpc_gf_xor(y_acc, py);
            }
            S_ref[rho] = s_acc;
            Y_ref[rho] = y_acc;
            q_ref[rho] = tpc_gf_xor(q_ref[rho], y_acc);
        }
        CHECK(memcmp(S_got, S_ref, M * sizeof(tpc_gf_t)) == 0,
              "table row_checks_dot_all S mismatch");
        CHECK(memcmp(Y_got, Y_ref, M * sizeof(tpc_gf_t)) == 0,
              "table row_checks_dot_all Y mismatch");
        CHECK(memcmp(q_got, q_ref, M * sizeof(tpc_gf_t)) == 0,
              "table row_checks_dot_all qpad mismatch");

        /* 3. streaming_row_open (send + receive passes over loopback) */
        {
            tpc_net_t n0;
            tpc_net_t n1;
            uint8_t ctx[OFF_CTX_LEN];
            tbl_open_arg_t a0;
            tbl_open_arg_t a1;
            pthread_t th;
            memset(ctx, 0x42, sizeof(ctx));
            CHECK(tpc_net_loopback_pair(&n0, &n1) == 0, "loopback");
            o0.net = &n0;
            o1.net = &n1;
            a0.o = &o0;
            a0.ctx = ctx;
            a0.g = g;
            a0.l = l;
            a0.lB = lB;
            a0.pi = pi;
            a0.Tlo = Tlo0;
            a0.E = E0;
            a0.rows = &rows0;
            a0.e_open = e_open0;
            a0.d_open = d_open0;
            a0.rc = -1;
            a1.o = &o1;
            a1.ctx = ctx;
            a1.g = g;
            a1.l = l;
            a1.lB = lB;
            a1.pi = pi;
            a1.Tlo = Tlo1;
            a1.E = E1;
            a1.rows = &rows1;
            a1.e_open = e_open1;
            a1.d_open = d_open1;
            a1.rc = -1;
            CHECK(pthread_create(&th, NULL, tbl_open_worker, &a1) == 0,
                  "pthread_create");
            tbl_open_worker(&a0);
            CHECK(pthread_join(th, NULL) == 0, "pthread_join");
            tpc_net_close(&n0);
            tpc_net_close(&n1);
            CHECK(a0.rc == 0 && a1.rc == 0,
                  "table streaming_row_open failed");
            CHECK(memcmp(e_open0, e_open1, M * sizeof(uint32_t)) == 0,
                  "table streaming_row_open e_open mismatch");
            CHECK(memcmp(d_open0, d_open1, g * sizeof(uint16_t)) == 0,
                  "table streaming_row_open d_open mismatch");
        }

        /* 4. assemble_tables */
        tpc_test_tbl_assemble_tables(&o0, g, l, D, pi, &rows0, sc, Tlo0,
                                     Thi, &kbit, e_open0, d_open0,
                                     tab_got);
        {
            size_t gi;
            tpc_gf_t sw[16][32];
            tpc_gf_t sv[TPC_OFF_CODE_LEN][32];
            tpc_gf_t st[32];
            tpc_gf_t sth[16];
            for (gi = 0U; gi < g; gi++) {
                const uint32_t *e = e_open0 + gi * TPC_OFF_CODE_LEN;
                const uint16_t dm = d_open0[gi];
                tpc_gf_t sk = aw_sigma(&o0, aw_get(&kbit, gi));
                tpc_block128_t *tab = tab_ref + gi * D;
                unsigned int it;
                unsigned int k;
                unsigned int xh;
                for (it = 0U; it < TPC_OFF_CODE_LEN; it++) {
                    size_t rw = pi[gi * TPC_OFF_CODE_LEN + it];
                    tpc_gf_t sa = aw_sigma(&o0, aw_get(&rows0, rw));
                    for (j = 0U; j < l; j++) {
                        sv[it][j] =
                            tpc_gf_xor(sc[rw * l + j],
                                       tpc_gf_sel((e[it] >> j) & 1U, sa));
                    }
                }
                for (k = 0U; k < 16U; k++) {
                    for (j = 0U; j < l; j++) {
                        sw[k][j].lo = sw[k][j].hi = 0U;
                    }
                    for (it = 0U; it < TPC_OFF_CODE_LEN; it++) {
                        if ((code_rows[k] >> it) & 1U) {
                            for (j = 0U; j < l; j++) {
                                sw[k][j] = tpc_gf_xor(sw[k][j], sv[it][j]);
                            }
                        }
                    }
                }
                for (j = 0U; j < l; j++) {
                    st[j] = aw_sigma(&o0, Tlo0[gi * l + j]);
                }
                for (k = 0U; k < 16U; k++) {
                    sth[k] =
                        tpc_gf_xor(sk, aw_sigma(&o0, Thi[gi * 16U + k]));
                }
                for (xh = 0U; xh < 16U; xh++) {
                    unsigned int dx = (dm >> xh) & 1U;
                    for (j = 0U; j < l; j++) {
                        tpc_gf_t v =
                            tpc_gf_xor(tpc_gf_xor(sth[xh], sw[xh][j]),
                                       tpc_gf_sel(dx, st[j]));
                        tab[xh * l + j] =
                            tpc_block128_from_u64(v.lo, v.hi);
                    }
                }
            }
        }
        CHECK(
            memcmp(tab_got, tab_ref, g * D * sizeof(tpc_block128_t)) == 0,
            "table assemble_tables mismatch");

        tpc_abits_release(&rows0);
        tpc_abits_release(&rows1);
        tpc_abits_release(&kbit);
        free(sc);
        free(sc_ref);
        free(S_got);
        free(Y_got);
        free(q_got);
        free(S_ref);
        free(Y_ref);
        free(q_ref);
        free(rbuf);
        free(cme);
        free(pi);
        free(e_open0);
        free(e_open1);
        free(d_open0);
        free(d_open1);
        free(Tlo0);
        free(Tlo1);
        free(Thi);
        free(E0);
        free(E1);
        free(tab_got);
        free(tab_ref);
    }
    printf("table kernels (l=16, l=32): PASS\n");
}

static void test_link_and_grcom_kernels(void)
{
    /* 1. link combine_idx */
    {
        static const size_t cnts[] = {0U, 1U,  2U,  3U,  4U,  5U,  7U,  8U,
                                      9U, 15U, 16U, 17U, 33U, 64U, 129U};
        static const uint16_t masks[] = {0x01FFU, 0x03FFU, 0x0FFFU,
                                         0xFFFFU};
        uint16_t vals[256 * TPC_GR_DEG];
        uint32_t idx[129];
        uint16_t msk[TPC_GR_DEG];
        uint16_t got[TPC_GR_DEG];
        uint16_t ref[TPC_GR_DEG];
        size_t i;
        size_t ci;
        size_t mi;

        for (i = 0U; i < 256U * TPC_GR_DEG; i++) {
            vals[i] = (uint16_t)(rnd64() & 0xFFFFU);
        }
        for (mi = 0U; mi < sizeof(masks) / sizeof(masks[0]); mi++) {
            uint16_t nm = masks[mi];
            for (ci = 0U; ci < sizeof(cnts) / sizeof(cnts[0]); ci++) {
                size_t cnt = cnts[ci];
                unsigned int d;
                for (d = 0U; d < TPC_GR_DEG; d++) {
                    msk[d] = (uint16_t)(rnd64() & 0xFFFFU);
                    ref[d] = msk[d];
                }
                for (i = 0U; i < cnt; i++) {
                    idx[i] = (uint32_t)(rnd64() & 255U);
                    for (d = 0U; d < TPC_GR_DEG; d++) {
                        ref[d] =
                            (uint16_t)(ref[d] +
                                       vals[(size_t)idx[i] * TPC_GR_DEG +
                                            d]);
                    }
                }
                for (d = 0U; d < TPC_GR_DEG; d++) {
                    ref[d] = (uint16_t)(ref[d] & nm);
                }
                tpc_test_link_combine_idx(got, vals, msk, idx, cnt, nm);
                CHECK(memcmp(got, ref, sizeof(got)) == 0,
                      "link combine_idx mismatch");
            }
        }
    }

    /* 2. link zk_eval_prover_fast and zk_eval_verifier_fast */
    {
        const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
        const unsigned int n = p->n;
        const uint16_t nm = (uint16_t)((1U << n) - 1U);
        const size_t m = 64U;
        const size_t T = TPC_OFF_LINK_CHECKS;
        tpc_off_t op;
        tpc_off_t ov;
        tpc_abits_t xb_p;
        tpc_abits_t xb_v;
        tpc_abits_t rb_p;
        tpc_abits_t rb_v;
        tpc_abits_t cot_p;
        tpc_abits_t cot_v;
        uint16_t xv[64];
        uint16_t rv[TPC_OFF_LINK_CHECKS];
        uint16_t X[TPC_OFF_LINK_CHECKS];
        size_t idx_off[TPC_OFF_LINK_CHECKS + 1U];
        uint32_t *all_idx = NULL;
        size_t tot_idx = 0U;
        size_t nand;
        size_t clen;
        uint8_t *corr = NULL;
        tpc_gf_t *a0 = NULL;
        tpc_gf_t *a1 = NULL;
        tpc_gf_t *zero_p = NULL;
        tpc_gf_t *zero_v = NULL;
        tpc_gf_t r = rnd_f128();
        tpc_gf_t w_sum;
        tpc_gf_t U;
        tpc_gf_t V;
        tpc_gf_t chk;
        size_t k;
        size_t i;
        unsigned int b;

        memset(&op, 0, sizeof(op));
        memset(&ov, 0, sizeof(ov));
        op.p = p;
        ov.p = p;
        op.id = 0U;
        ov.id = 1U;
        op.delta = rnd_f128();
        op.delta.lo |= 1ULL;
        ov.delta = rnd_f128();
        ov.delta.lo |= 1ULL;

        idx_off[0] = 0U;
        for (k = 0U; k < T; k++) {
            size_t cnt = (size_t)(rnd64() % 18U);
            idx_off[k + 1U] = idx_off[k] + cnt;
        }
        tot_idx = idx_off[T];
        nand = tot_idx * (size_t)(n - 1U);
        clen = (nand + 7U) / 8U;
        all_idx = (uint32_t *)malloc((tot_idx + 1U) * sizeof(uint32_t));
        corr = (uint8_t *)calloc(clen + 1U, 1U);
        a0 = (tpc_gf_t *)calloc(nand + 1U, sizeof(tpc_gf_t));
        a1 = (tpc_gf_t *)calloc(nand + 1U, sizeof(tpc_gf_t));
        zero_p = (tpc_gf_t *)calloc(T * n, sizeof(tpc_gf_t));
        zero_v = (tpc_gf_t *)calloc(T * n, sizeof(tpc_gf_t));
        CHECK(all_idx && corr && a0 && a1 && zero_p && zero_v, "alloc");
        CHECK(tpc_abits_alloc(&xb_p, m * n) == 0 &&
                  tpc_abits_alloc(&xb_v, m * n) == 0 &&
                  tpc_abits_alloc(&rb_p, T * n) == 0 &&
                  tpc_abits_alloc(&rb_v, T * n) == 0 &&
                  tpc_abits_alloc(&cot_p, nand + 1U) == 0 &&
                  tpc_abits_alloc(&cot_v, nand + 1U) == 0,
              "abits alloc");

        /* Prover knows xv and rv; verifier has share 0 on prover's bits.
         */
        for (i = 0U; i < m; i++) {
            xv[i] = (uint16_t)(rnd64() & nm);
            for (b = 0U; b < n; b++) {
                aw_t w0;
                aw_t w1;
                make_auth_pair(op.delta, ov.delta,
                               (uint8_t)((xv[i] >> b) & 1U), 0U, &w0, &w1);
                aw_put(&xb_p, i * n + b, w0);
                aw_put(&xb_v, i * n + b, w1);
            }
        }
        for (k = 0U; k < T; k++) {
            uint16_t acc = (uint16_t)(rnd64() & nm);
            rv[k] = acc;
            for (b = 0U; b < n; b++) {
                aw_t w0;
                aw_t w1;
                make_auth_pair(op.delta, ov.delta,
                               (uint8_t)((rv[k] >> b) & 1U), 0U, &w0, &w1);
                aw_put(&rb_p, k * n + b, w0);
                aw_put(&rb_v, k * n + b, w1);
            }
            for (i = idx_off[k]; i < idx_off[k + 1U]; i++) {
                all_idx[i] = (uint32_t)(rnd64() % m);
                acc = (uint16_t)((acc + xv[all_idx[i]]) & nm);
            }
            X[k] = acc;
        }
        for (i = 0U; i < nand; i++) {
            aw_t w0;
            aw_t w1;
            make_auth_pair(op.delta, ov.delta, (uint8_t)(rnd64() & 1U), 0U,
                           &w0, &w1);
            aw_put(&cot_p, i, w0);
            aw_put(&cot_v, i, w1);
        }

        tpc_test_link_zk_eval_prover(&op, &cot_p, corr, a0, a1, all_idx,
                                     idx_off, &xb_p, xv, &rb_p, rv, X,
                                     zero_p);
        CHECK(tpc_test_link_zk_eval_verifier(&ov, m, all_idx, idx_off,
                                             &xb_v, &rb_v, &cot_v, corr, X,
                                             r, zero_v, &w_sum) == 0,
              "zk_eval_verifier failed");

        /* Check exact MAC equality zero_p == zero_v and algebraic identity
         * w_sum == U ^ V * delta_v, plus bit-identical match to reference.
         */
        CHECK(memcmp(zero_p, zero_v, T * n * sizeof(tpc_gf_t)) == 0,
              "link zk zero_p != zero_v");
        U = tpc_f128_horner(a0, nand, r);
        V = tpc_f128_horner(a1, nand, r);
        chk = tpc_gf_xor(U, tpc_f128_mul(V, ov.delta));
        CHECK(w_sum.lo == chk.lo && w_sum.hi == chk.hi,
              "link zk algebraic check failed");

        /* Portable reference check on verifier's B_g = px*py + kz*delta.
         */
        {
            const tpc_gf_t p128 = {0x87ULL, 0ULL};
            tpc_gf_t *b_ref =
                (tpc_gf_t *)calloc(nand + 1U, sizeof(tpc_gf_t));
            size_t gpos = 0U;
            CHECK(b_ref != NULL, "alloc b_ref");
            for (k = 0U; k < T; k++) {
                tpc_gf_t acc[16];
                for (b = 0U; b < n; b++) {
                    acc[b] = tpc_gf_xor(
                        gf_load(&rb_v.key[k * n + b]),
                        tpc_gf_sel(rb_v.bit[k * n + b], ov.delta));
                }
                for (i = idx_off[k]; i < idx_off[k + 1U]; i++) {
                    size_t j = (size_t)all_idx[i];
                    tpc_gf_t ct = {0U, 0U};
                    for (b = 0U; b < n; b++) {
                        tpc_gf_t xt = tpc_gf_xor(
                            gf_load(&xb_v.key[j * n + b]),
                            tpc_gf_sel(xb_v.bit[j * n + b], ov.delta));
                        tpc_gf_t s = tpc_gf_xor(acc[b], xt);
                        if (b > 0U) {
                            s = tpc_gf_xor(s, ct);
                        }
                        if (b + 1U < n) {
                            tpc_gf_t px =
                                (b > 0U) ? tpc_gf_xor(acc[b], ct) : acc[b];
                            tpc_gf_t py =
                                (b > 0U) ? tpc_gf_xor(xt, ct) : xt;
                            uint8_t d = off_getbit(corr, gpos);
                            tpc_gf_t kz =
                                tpc_gf_xor(gf_load(&cot_v.key[gpos]),
                                           tpc_gf_sel(d, ov.delta));
                            tpc_gf_t p0 = ref_gf_mul(px, py, 128U, p128);
                            tpc_gf_t p1 =
                                ref_gf_mul(kz, ov.delta, 128U, p128);
                            b_ref[gpos] = tpc_gf_xor(p0, p1);
                            gpos++;
                            ct = (b > 0U) ? tpc_gf_xor(kz, ct) : kz;
                        }
                        acc[b] = s;
                    }
                }
            }
            {
                tpc_gf_t w_ref = ref_f128_horner(b_ref, nand, r);
                CHECK(w_sum.lo == w_ref.lo && w_sum.hi == w_ref.hi,
                      "link zk w_sum != bit-serial reference");
            }
            free(b_ref);
        }

        tpc_abits_release(&xb_p);
        tpc_abits_release(&xb_v);
        tpc_abits_release(&rb_p);
        tpc_abits_release(&rb_v);
        tpc_abits_release(&cot_p);
        tpc_abits_release(&cot_v);
        free(all_idx);
        free(corr);
        free(a0);
        free(a1);
        free(zero_p);
        free(zero_v);
    }

    /* 3. grcom accum8_chunk */
    {
        static const size_t cnts[] = {1U,  7U,  8U,  9U,  15U, 16U,
                                      17U, 31U, 32U, 33U, 64U, 137U};
        static const unsigned int bases[] = {0U, 8U, 16U, 40U, 120U, 248U};
        static uint8_t gbuf[8][16U * TPC_SHAKE128_RATE];
        const size_t m = 200U;
        uint16_t acc_got[200];
        uint16_t acc_ref[200];
        uint16_t ab_got[TPC_GR_DEG * 200];
        uint16_t ab_ref[TPC_GR_DEG * 200];
        size_t ci;
        size_t bi;
        size_t i;
        unsigned int k;

        for (k = 0U; k < 8U; k++) {
            for (i = 0U; i < sizeof(gbuf[0]); i++) {
                gbuf[k][i] = (uint8_t)(rnd64() & 0xFFU);
            }
        }
        for (bi = 0U; bi < sizeof(bases) / sizeof(bases[0]); bi++) {
            unsigned int base = bases[bi];
            for (ci = 0U; ci < sizeof(cnts) / sizeof(cnts[0]); ci++) {
                size_t cnt = cnts[ci];
                size_t woff = 13U;
                size_t j;
                for (i = 0U; i < m; i++) {
                    acc_got[i] = acc_ref[i] =
                        (uint16_t)(rnd64() & 0xFFFFU);
                }
                for (i = 0U; i < TPC_GR_DEG * m; i++) {
                    ab_got[i] = ab_ref[i] = (uint16_t)(rnd64() & 0xFFFFU);
                }
                tpc_test_grcom_accum8_chunk(acc_got, ab_got, m, woff, cnt,
                                            gbuf, base);
                for (j = 0U; j < cnt; j++) {
                    for (k = 0U; k < 8U; k++) {
                        uint16_t v =
                            (uint16_t)gbuf[k][2U * j] |
                            (uint16_t)((uint16_t)gbuf[k][2U * j + 1U]
                                       << 8);
                        unsigned int e = base + k;
                        unsigned int bit;
                        acc_ref[woff + j] =
                            (uint16_t)(acc_ref[woff + j] + v);
                        for (bit = 0U; bit < TPC_GR_DEG; bit++) {
                            if ((e >> bit) & 1U) {
                                ab_ref[(size_t)bit * m + woff + j] =
                                    (uint16_t)(ab_ref[(size_t)bit * m +
                                                      woff + j] +
                                               v);
                            }
                        }
                    }
                }
                CHECK(memcmp(acc_got, acc_ref, sizeof(acc_got)) == 0,
                      "grcom accum8_chunk acc mismatch");
                CHECK(memcmp(ab_got, ab_ref, sizeof(ab_got)) == 0,
                      "grcom accum8_chunk acc_bits mismatch");
            }
        }
    }
    printf("link and grcom kernels: PASS\n");
}

static void test_chal_mul_kernels(void)
{
    static const size_t widths[] = {1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U};
    static const tpc_level_t levels[3] = {TPC_LEVEL_44, TPC_LEVEL_65,
                                          TPC_LEVEL_87};
    uint16_t acc[TPC_N * 9U];
    uint16_t ref[TPC_N * 9U];
    uint16_t in[TPC_N * 9U];
    uint8_t ctilde[TPC_MAX_CTILDE_BYTES];
    size_t wi;
    size_t li;
    size_t i;
    size_t t;
    int sgn;

    /* Edge cases: empty challenge, all-add, all-sub, mixed. */
    for (li = 0U; li < 4U; li++) {
        tpc_chal_t c;
        memset(&c, 0, sizeof(c));
        if (li == 1U) {
            c.w = 5U;
            for (t = 0U; t < c.w; t++) {
                c.pos[t] = (uint16_t)(t * 51U);
                c.sgn[t] = 1;
            }
        } else if (li == 2U) {
            c.w = 5U;
            for (t = 0U; t < c.w; t++) {
                c.pos[t] = (uint16_t)(t * 51U + 1U);
                c.sgn[t] = -1;
            }
        } else if (li == 3U) {
            c.w = 7U;
            c.pos[0] = 0U;
            c.sgn[0] = 1;
            c.pos[1] = 1U;
            c.sgn[1] = -1;
            c.pos[2] = 63U;
            c.sgn[2] = 1;
            c.pos[3] = 128U;
            c.sgn[3] = -1;
            c.pos[4] = 191U;
            c.sgn[4] = 1;
            c.pos[5] = 254U;
            c.sgn[5] = -1;
            c.pos[6] = 255U;
            c.sgn[6] = 1;
        }
        for (wi = 0U; wi < sizeof(widths) / sizeof(widths[0]); wi++) {
            const size_t w = widths[wi];
            const size_t tot = TPC_N * w;
            for (sgn = -1; sgn <= 1; sgn += 2) {
                for (i = 0U; i < tot; i++) {
                    acc[i] = ref[i] = (uint16_t)(rnd64() & 0xFFFFU);
                    in[i] = (uint16_t)(rnd64() & 0xFFFFU);
                }
                for (t = 0U; t < c.w; t++) {
                    size_t s = (size_t)c.pos[t] * w;
                    int add = (c.sgn[t] * sgn) > 0;
                    for (i = 0U; i < tot - s; i++) {
                        ref[s + i] = add ? (uint16_t)(ref[s + i] + in[i])
                                         : (uint16_t)(ref[s + i] - in[i]);
                    }
                    for (i = 0U; i < s; i++) {
                        ref[i] =
                            add ? (uint16_t)(ref[i] - in[tot - s + i])
                                : (uint16_t)(ref[i] + in[tot - s + i]);
                    }
                }
                tpc_chal_mul_acc_u16(acc, &c, in, w, sgn);
                CHECK(memcmp(acc, ref, tot * sizeof(uint16_t)) == 0,
                      "chal_mul_acc_u16 edge mismatch");
            }
        }
    }

    /* Full ML-DSA-44/65/87 sampled challenges across all widths 1..9. */
    for (li = 0U; li < 3U; li++) {
        const tpc_params_t *p = tpc_params_get(levels[li]);
        tpc_chal_t cr;
        for (i = 0U; i < sizeof(ctilde); i++) {
            ctilde[i] = (uint8_t)(li * 71U + i * 19U + 3U);
        }
        tpc_fips_sample_in_ball(&cr, p, ctilde);
        for (wi = 0U; wi < sizeof(widths) / sizeof(widths[0]); wi++) {
            const size_t w = widths[wi];
            const size_t tot = TPC_N * w;
            for (sgn = -1; sgn <= 1; sgn += 2) {
                for (i = 0U; i < tot; i++) {
                    acc[i] = ref[i] = (uint16_t)(rnd64() & 0xFFFFU);
                    in[i] = (uint16_t)(rnd64() & 0xFFFFU);
                }
                in[0] = 0x8000U;
                in[tot - 1U] = 0xFFFFU;
                for (t = 0U; t < cr.w; t++) {
                    size_t s = (size_t)cr.pos[t] * w;
                    int add = (cr.sgn[t] * sgn) > 0;
                    for (i = 0U; i < tot - s; i++) {
                        ref[s + i] = add ? (uint16_t)(ref[s + i] + in[i])
                                         : (uint16_t)(ref[s + i] - in[i]);
                    }
                    for (i = 0U; i < s; i++) {
                        ref[i] =
                            add ? (uint16_t)(ref[i] - in[tot - s + i])
                                : (uint16_t)(ref[i] + in[tot - s + i]);
                    }
                }
                tpc_chal_mul_acc_u16(acc, &cr, in, w, sgn);
                CHECK(memcmp(acc, ref, tot * sizeof(uint16_t)) == 0,
                      "chal_mul_acc_u16 sampled mismatch");
            }
        }
    }
    printf("chal_mul_acc_u16 kernels: PASS\n");
}

int main(void)
{
    test_gf_kernels();
    test_chal_mul_kernels();
    test_gmw_kernels();
    test_table_kernels();
    test_link_and_grcom_kernels();
    printf("test_simd_kernels: PASS\n");
    return 0;
}
