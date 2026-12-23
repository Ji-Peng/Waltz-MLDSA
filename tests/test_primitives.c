/*
 * Unit tests for poly (R_q arithmetic + mldsa-native NTT), prg (FIPS 202
 * SHAKE128/SHAKE256 + PRG), and bshare (bit vectors, XOR, 128-bit blocks).
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bshare.h"
#include "fips204.h"
#include "oracle.h"
#include "params.h"
#include "poly.h"
#include "prg.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            exit(1);                                                  \
        }                                                             \
    } while (0)

/* Schoolbook negacyclic multiplication mod (X^256 + 1, q). */
static void poly_mul_schoolbook(tpc_poly_t *r, const tpc_poly_t *a,
                                const tpc_poly_t *b)
{
    size_t i;
    size_t j;
    int64_t acc[TPC_N];
    memset(acc, 0, sizeof(acc));

    for (i = 0U; i < TPC_N; i++) {
        int64_t ca = (int64_t)tpc_mod_q((int64_t)a->coeffs[i]);
        for (j = 0U; j < TPC_N; j++) {
            int64_t cb = (int64_t)tpc_mod_q((int64_t)b->coeffs[j]);
            int64_t prod = (ca * cb) % (int64_t)TPC_Q;
            if (i + j < TPC_N) {
                acc[i + j] += prod;
            } else {
                acc[i + j - TPC_N] -= prod;
            }
        }
    }

    for (i = 0U; i < TPC_N; i++) {
        r->coeffs[i] = tpc_mod_q(acc[i]);
    }
}

static void test_poly(void)
{
    uint8_t seed[TPC_PRG_SEED_BYTES];
    tpc_prg_t prg;
    tpc_poly_t a;
    tpc_poly_t b;
    tpc_poly_t c;
    tpc_poly_t ref;
    tpc_poly_t got;
    tpc_poly_t acc;
    tpc_poly_t a_ntt;
    tpc_poly_t b_ntt;
    tpc_poly_t c_ntt;
    size_t i;

    memset(seed, 0x5AU, sizeof(seed));
    tpc_prg_init(&prg, seed, 1ULL);
    tpc_prg_uniform_vec(&prg, a.coeffs, TPC_N);
    tpc_prg_uniform_vec(&prg, b.coeffs, TPC_N);
    tpc_prg_uniform_vec(&prg, c.coeffs, TPC_N);
    tpc_prg_release(&prg);

    /* NTT multiplication vs schoolbook. */
    poly_mul_schoolbook(&ref, &a, &b);
    tpc_poly_mul(&got, &a, &b);
    for (i = 0U; i < TPC_N; i++) {
        CHECK(got.coeffs[i] >= 0 && got.coeffs[i] < TPC_Q,
              "poly_mul coefficient out of canonical range");
    }
    CHECK(tpc_poly_equal(&got, &ref), "poly_mul != schoolbook");

    /* Aliasing: r == a. */
    got = a;
    tpc_poly_mul(&got, &got, &b);
    CHECK(tpc_poly_equal(&got, &ref), "poly_mul aliased r == a failed");

    /* Add/sub/neg/scale identities. */
    tpc_poly_add(&got, &a, &b);
    tpc_poly_sub(&got, &got, &b);
    CHECK(tpc_poly_equal(&got, &a), "(a + b) - b != a");

    tpc_poly_neg(&got, &a);
    tpc_poly_add(&got, &got, &a);
    tpc_poly_zero(&ref);
    CHECK(tpc_poly_equal(&got, &ref), "a + (-a) != 0");

    tpc_poly_scale(&got, &a, 17);
    for (i = 0U; i < TPC_N; i++) {
        ref.coeffs[i] = tpc_mul_mod(a.coeffs[i], 17);
    }
    CHECK(tpc_poly_equal(&got, &ref), "poly_scale mismatch");

    /* Matrix-style NTT multiply-accumulate: a * b + c * b == (a + c) * b.
     */
    a_ntt = a;
    b_ntt = b;
    c_ntt = c;
    tpc_poly_ntt(&a_ntt);
    tpc_poly_ntt(&b_ntt);
    tpc_poly_ntt(&c_ntt);
    tpc_poly_zero(&acc);
    tpc_poly_mac_ntt(&acc, &a_ntt, &b_ntt);
    tpc_poly_mac_ntt(&acc, &c_ntt, &b_ntt);
    tpc_poly_invntt_tomont(&acc);

    tpc_poly_add(&ref, &a, &c);
    tpc_poly_mul(&ref, &ref, &b);
    CHECK(tpc_poly_equal(&acc, &ref), "poly_mac_ntt mismatch");

    /* Uniform NTT matrix entry A[row][col] multiplication check. */
    tpc_poly_uniform_ntt(&a_ntt, seed, 2U, 3U);
    tpc_poly_mul_ntt(&got, &a_ntt, &b);
    for (i = 0U; i < TPC_N; i++) {
        CHECK(got.coeffs[i] >= 0 && got.coeffs[i] < TPC_Q,
              "poly_mul_ntt out of canonical range");
    }

    /* Infinity norm on centered representatives. */
    tpc_poly_zero(&ref);
    ref.coeffs[5] = TPC_Q - 123;
    ref.coeffs[19] = 45;
    CHECK(tpc_poly_inf_norm(&ref) == 123, "poly_inf_norm mismatch");
}

static void test_prg(void)
{
    /* NIST FIPS 202 empty-input vectors (first 16 bytes). */
    static const uint8_t exp_shake128_empty[16] = {
        0x7FU, 0x9CU, 0x2BU, 0xA4U, 0xE8U, 0x8FU, 0x82U, 0x7DU,
        0x61U, 0x60U, 0x45U, 0x50U, 0x76U, 0x05U, 0x85U, 0x3EU};
    static const uint8_t exp_shake256_empty[16] = {
        0x46U, 0xB9U, 0xDDU, 0x2BU, 0x0BU, 0xA8U, 0x8DU, 0x13U,
        0x23U, 0x3BU, 0x3FU, 0xEBU, 0x74U, 0x3EU, 0xEBU, 0x24U};
    uint8_t out1[64];
    uint8_t out2[64];
    uint8_t seed[TPC_PRG_SEED_BYTES];
    tpc_shake128_t s128;
    tpc_shake256_t s256;
    tpc_prg_t p1;
    tpc_prg_t p2;
    size_t i;

    tpc_shake128(out1, 16U, NULL, 0U);
    CHECK(memcmp(out1, exp_shake128_empty, 16U) == 0,
          "SHAKE128 empty vector mismatch");

    tpc_shake256(out1, 16U, NULL, 0U);
    CHECK(memcmp(out1, exp_shake256_empty, 16U) == 0,
          "SHAKE256 empty vector mismatch");

    /* Incremental vs one-shot equivalence for SHAKE128 and SHAKE256. */
    for (i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(i * 7U + 3U);
    }
    tpc_shake128(out1, sizeof(out1), seed, sizeof(seed));
    tpc_shake128_init(&s128);
    tpc_shake128_absorb(&s128, seed, 11U);
    tpc_shake128_absorb(&s128, seed + 11U, sizeof(seed) - 11U);
    tpc_shake128_finalize(&s128);
    tpc_shake128_squeeze(&s128, out2, 23U);
    tpc_shake128_squeeze(&s128, out2 + 23U, sizeof(out2) - 23U);
    tpc_shake128_release(&s128);
    CHECK(memcmp(out1, out2, sizeof(out1)) == 0,
          "SHAKE128 incremental mismatch");

    tpc_shake256(out1, sizeof(out1), seed, sizeof(seed));
    tpc_shake256_init(&s256);
    tpc_shake256_absorb(&s256, seed, 17U);
    tpc_shake256_absorb(&s256, seed + 17U, sizeof(seed) - 17U);
    tpc_shake256_finalize(&s256);
    tpc_shake256_squeeze(&s256, out2, 19U);
    tpc_shake256_squeeze(&s256, out2 + 19U, sizeof(out2) - 19U);
    tpc_shake256_release(&s256);
    CHECK(memcmp(out1, out2, sizeof(out1)) == 0,
          "SHAKE256 incremental mismatch");

    /* PRG determinism, domain separation, and mod-q range. */
    tpc_prg_init(&p1, seed, 42ULL);
    tpc_prg_init(&p2, seed, 42ULL);
    CHECK(tpc_prg_u64(&p1) == tpc_prg_u64(&p2), "PRG not deterministic");
    CHECK(tpc_prg_u32(&p1) == tpc_prg_u32(&p2), "PRG u32 mismatch");
    for (i = 0U; i < 512U; i++) {
        int32_t v = tpc_prg_mod_q(&p1);
        CHECK(v >= 0 && v < TPC_Q, "tpc_prg_mod_q out of range");
    }
    tpc_prg_release(&p1);
    tpc_prg_release(&p2);

    tpc_prg_init(&p1, seed, 1ULL);
    tpc_prg_init(&p2, seed, 2ULL);
    CHECK(tpc_prg_u64(&p1) != tpc_prg_u64(&p2),
          "PRG domain separation failed");
    tpc_prg_release(&p1);
    tpc_prg_release(&p2);

    /* Incremental 4-way SHAKE256 vs four independent SHAKE256 calls. */
    {
        static const size_t lens[] = {0U, 1U, 7U, 135U, 136U, 137U, 409U};
        uint8_t in[4][512];
        uint8_t ref[4][200];
        uint8_t got[4][200];
        size_t li;
        size_t j;
        for (j = 0U; j < 4U; j++) {
            for (i = 0U; i < sizeof(in[0]); i++) {
                in[j][i] = (uint8_t)(i * 13U + j * 37U + 5U);
            }
        }
        for (li = 0U; li < sizeof(lens) / sizeof(lens[0]); li++) {
            size_t len = lens[li];
            size_t split = len / 3U;
            tpc_shake256x4_t x4;
            for (j = 0U; j < 4U; j++) {
                tpc_shake256(ref[j], sizeof(ref[0]), in[j], len);
            }
            tpc_shake256x4_init(&x4);
            tpc_shake256x4_absorb(&x4, in[0], in[1], in[2], in[3], split);
            tpc_shake256x4_absorb(&x4, in[0] + split, in[1] + split,
                                  in[2] + split, in[3] + split,
                                  len - split);
            tpc_shake256x4_finalize(&x4);
            tpc_shake256x4_squeeze(&x4, got[0], got[1], got[2], got[3],
                                   64U);
            tpc_shake256x4_squeeze(&x4, got[0] + 64U, got[1] + 64U,
                                   got[2] + 64U, got[3] + 64U,
                                   sizeof(got[0]) - 64U);
            tpc_shake256x4_release(&x4);
            for (j = 0U; j < 4U; j++) {
                CHECK(memcmp(ref[j], got[j], sizeof(ref[0])) == 0,
                      "incremental shake256x4 mismatch");
            }
        }
    }
}

static void ref_tree_hash(uint8_t out[TPC_HASH_BYTES], const uint8_t *hdr,
                          size_t hlen, const uint8_t *payload, size_t len)
{
    size_t lane_len = (len + 3U) / 4U;
    uint8_t leaves[4][64];
    uint8_t len_le[8];
    uint8_t dom;
    tpc_shake256_t st;
    size_t j;
    size_t k;

    for (k = 0U; k < 8U; k++) {
        len_le[k] = (uint8_t)(((uint64_t)len >> (8U * k)) & 0xFFU);
    }
    for (j = 0U; j < 4U; j++) {
        uint8_t jb = (uint8_t)j;
        dom = 0xF1U;
        tpc_shake256_init(&st);
        tpc_shake256_absorb(&st, &dom, 1U);
        tpc_shake256_absorb(&st, hdr, hlen);
        tpc_shake256_absorb(&st, &jb, 1U);
        tpc_shake256_absorb(&st, len_le, 8U);
        for (k = 0U; k < lane_len; k++) {
            size_t idx = j * lane_len + k;
            uint8_t b = (idx < len) ? payload[idx] : 0U;
            tpc_shake256_absorb(&st, &b, 1U);
        }
        tpc_shake256_finalize(&st);
        tpc_shake256_squeeze(&st, leaves[j], 64U);
        tpc_shake256_release(&st);
    }
    dom = 0xF2U;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, &dom, 1U);
    tpc_shake256_absorb(&st, hdr, hlen);
    tpc_shake256_absorb(&st, len_le, 8U);
    for (j = 0U; j < 4U; j++) {
        tpc_shake256_absorb(&st, leaves[j], 64U);
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, TPC_HASH_BYTES);
    tpc_shake256_release(&st);
}

static void test_oracle(void)
{
    uint8_t sid[TPC_PID_BYTES];
    uint8_t mu[TPC_MU_BYTES];
    uint8_t ctx[73];
    uint8_t ctilde[48];
    tpc_block128_t blocks[37];
    uint16_t elems[37 * TPC_GR_DEG];
    uint8_t pay[37 * 16];
    uint8_t got[TPC_HASH_BYTES];
    uint8_t ref[TPC_HASH_BYTES];
    size_t i;
    static const size_t counts[] = {0U, 1U, 3U, 17U, 37U};
    size_t ci;

    for (i = 0U; i < sizeof(sid); i++) {
        sid[i] = (uint8_t)(0xA0U + i);
    }
    for (i = 0U; i < sizeof(mu); i++) {
        mu[i] = (uint8_t)(0x30U + i);
    }
    for (i = 0U; i < sizeof(ctx); i++) {
        ctx[i] = (uint8_t)(0x50U + i);
    }
    for (i = 0U; i < sizeof(ctilde); i++) {
        ctilde[i] = (uint8_t)(0x70U + i);
    }
    for (i = 0U; i < 37U; i++) {
        blocks[i] = tpc_block128_from_u64(0x0102030405060708ULL + i,
                                          0x1122334455667788ULL ^ i);
        tpc_block128_store_le(pay + 16U * i, blocks[i]);
    }
    for (i = 0U; i < 37U * TPC_GR_DEG; i++) {
        elems[i] = (uint16_t)(0x1234U + i * 257U);
    }

    for (ci = 0U; ci < sizeof(counts) / sizeof(counts[0]); ci++) {
        size_t cnt = counts[ci];
        uint32_t att = (uint32_t)(100U + ci);
        uint8_t dig_hdr[1U + TPC_PID_BYTES + 4U + 1U + TPC_MU_BYTES];
        uint8_t mac_hdr[1U + sizeof(ctx) + 1U];
        uint8_t rel_hdr[1U + TPC_PID_BYTES + 4U + sizeof(ctilde)];
        uint8_t mac_pay[37 * 16];

        dig_hdr[0] = TPC_TAG_DIG;
        memcpy(dig_hdr + 1, sid, TPC_PID_BYTES);
        dig_hdr[1 + TPC_PID_BYTES] = (uint8_t)(att & 0xFFU);
        dig_hdr[2 + TPC_PID_BYTES] = (uint8_t)((att >> 8) & 0xFFU);
        dig_hdr[3 + TPC_PID_BYTES] = (uint8_t)((att >> 16) & 0xFFU);
        dig_hdr[4 + TPC_PID_BYTES] = (uint8_t)((att >> 24) & 0xFFU);
        dig_hdr[5 + TPC_PID_BYTES] = 1U;
        memcpy(dig_hdr + 6 + TPC_PID_BYTES, mu, TPC_MU_BYTES);

        tpc_oracle_dig(got, sid, att, 1U, mu, blocks, cnt);
        ref_tree_hash(ref, dig_hdr, sizeof(dig_hdr), pay, cnt * 16U);
        CHECK(memcmp(got, ref, TPC_HASH_BYTES) == 0,
              "tpc_oracle_dig tree hash mismatch");

        mac_hdr[0] = TPC_TAG_MAC;
        memcpy(mac_hdr + 1, ctx, sizeof(ctx));
        mac_hdr[1 + sizeof(ctx)] = 0U;
        for (i = 0U; i < cnt * TPC_GR_DEG; i++) {
            mac_pay[2U * i] = (uint8_t)(elems[i] & 0xFFU);
            mac_pay[2U * i + 1U] = (uint8_t)(elems[i] >> 8);
        }
        tpc_oracle_mac(got, ctx, sizeof(ctx), 0U, elems, cnt);
        ref_tree_hash(ref, mac_hdr, sizeof(mac_hdr), mac_pay, cnt * 16U);
        CHECK(memcmp(got, ref, TPC_HASH_BYTES) == 0,
              "tpc_oracle_mac tree hash mismatch");

        rel_hdr[0] = TPC_TAG_REL;
        memcpy(rel_hdr + 1, sid, TPC_PID_BYTES);
        rel_hdr[1 + TPC_PID_BYTES] = (uint8_t)(att & 0xFFU);
        rel_hdr[2 + TPC_PID_BYTES] = (uint8_t)((att >> 8) & 0xFFU);
        rel_hdr[3 + TPC_PID_BYTES] = (uint8_t)((att >> 16) & 0xFFU);
        rel_hdr[4 + TPC_PID_BYTES] = (uint8_t)((att >> 24) & 0xFFU);
        memcpy(rel_hdr + 5 + TPC_PID_BYTES, ctilde, sizeof(ctilde));
        tpc_oracle_rel(got, sid, att, ctilde, sizeof(ctilde), blocks, cnt);
        ref_tree_hash(ref, rel_hdr, sizeof(rel_hdr), pay, cnt * 16U);
        CHECK(memcmp(got, ref, TPC_HASH_BYTES) == 0,
              "tpc_oracle_rel tree hash mismatch");
    }
}

static void test_bshare(void)
{
    uint8_t raw[16];
    uint8_t roundtrip[16];
    tpc_block128_t b0;
    tpc_block128_t b1;
    tpc_block128_t bx;
    tpc_block128_t arr_a[2];
    tpc_block128_t arr_b[2];
    tpc_block128_t arr_c[2];
    tpc_bitvec_t v0;
    tpc_bitvec_t v1;
    tpc_bitvec_t vx;
    size_t i;

    for (i = 0U; i < 16U; i++) {
        raw[i] = (uint8_t)(0x10U + i);
    }
    b0 = tpc_block128_load_le(raw);
    tpc_block128_store_le(roundtrip, b0);
    CHECK(memcmp(raw, roundtrip, 16U) == 0,
          "block128 load/store mismatch");

    b1 = tpc_block128_from_u64(0x0123456789ABCDEFULL,
                               0xFEDCBA9876543210ULL);
    bx = tpc_block128_xor(b0, b1);
    CHECK(tpc_block128_eq(tpc_block128_xor(bx, b1), b0),
          "block128 XOR involution failed");
    CHECK(tpc_block128_lsb(b1) == 1U, "block128 LSB mismatch");
    CHECK(tpc_block128_lsb(tpc_block128_set_lsb(b1, 0U)) == 0U,
          "block128 set_lsb(0) failed");
    CHECK(tpc_block128_eq(tpc_block128_select(0U, b0, b1), b0),
          "block128 select(0) failed");
    CHECK(tpc_block128_eq(tpc_block128_select(1U, b0, b1), b1),
          "block128 select(1) failed");

    arr_a[0] = b0;
    arr_a[1] = b1;
    arr_b[0] = b1;
    arr_b[1] = b0;
    tpc_block128_xor_arr(arr_c, arr_a, arr_b, 2U);
    CHECK(tpc_block128_eq(arr_c[0], bx) && tpc_block128_eq(arr_c[1], bx),
          "block128_xor_arr mismatch");

    /* Bit vectors with non-byte-aligned width (e.g., 3 * 9 = 27 bits). */
    CHECK(tpc_bitvec_alloc(&v0, 27U) == 0, "bitvec_alloc v0 failed");
    CHECK(tpc_bitvec_alloc(&v1, 27U) == 0, "bitvec_alloc v1 failed");
    CHECK(tpc_bitvec_alloc(&vx, 27U) == 0, "bitvec_alloc vx failed");

    tpc_bitvec_pack_u32(&v0, 0U, 0x155U, 9U);
    tpc_bitvec_pack_u32(&v0, 9U, 0x0AAU, 9U);
    tpc_bitvec_pack_u32(&v0, 18U, 0x1FFU, 9U);
    CHECK(tpc_bitvec_unpack_u32(&v0, 0U, 9U) == 0x155U, "unpack 0 failed");
    CHECK(tpc_bitvec_unpack_u32(&v0, 9U, 9U) == 0x0AAU, "unpack 9 failed");
    CHECK(tpc_bitvec_unpack_u32(&v0, 18U, 9U) == 0x1FFU,
          "unpack 18 failed");

    tpc_bitvec_not(&v1, &v0);
    tpc_bitvec_xor(&vx, &v0, &v1);
    CHECK(tpc_bitvec_popcount(&vx) == 27U, "v ^ ~v popcount != 27");

    tpc_bitvec_and(&vx, &v0, &v1);
    CHECK(tpc_bitvec_popcount(&vx) == 0U, "v & ~v popcount != 0");

    tpc_bitvec_flip(&v0, 13U);
    CHECK(!tpc_bitvec_equal(&v0, &vx), "bitvec_equal false positive");
    tpc_bitvec_free(&v0);
    tpc_bitvec_free(&v1);
    tpc_bitvec_free(&vx);
}

static void test_chal_mul_u16(void)
{
    static const size_t widths[] = {1U, 3U, TPC_GR_DEG, 12U};
    uint16_t acc[TPC_N * 12U];
    uint16_t ref[TPC_N * 12U];
    uint16_t in[TPC_N * 12U];
    tpc_chal_t c;
    size_t wi;
    size_t i;
    size_t t;
    int sgn;

    c.w = 7U;
    c.pos[0] = 0U;
    c.sgn[0] = 1;
    c.pos[1] = 1U;
    c.sgn[1] = -1;
    c.pos[2] = 17U;
    c.sgn[2] = 1;
    c.pos[3] = 128U;
    c.sgn[3] = -1;
    c.pos[4] = 200U;
    c.sgn[4] = 1;
    c.pos[5] = 254U;
    c.sgn[5] = -1;
    c.pos[6] = 255U;
    c.sgn[6] = 1;

    for (wi = 0U; wi < sizeof(widths) / sizeof(widths[0]); wi++) {
        size_t w = widths[wi];
        size_t tot = TPC_N * w;
        for (sgn = -1; sgn <= 1; sgn += 2) {
            for (i = 0U; i < tot; i++) {
                acc[i] = ref[i] = (uint16_t)(0x3141U + i * 37U);
                in[i] = (uint16_t)(0x2718U + i * 19U);
            }
            for (t = 0U; t < c.w; t++) {
                size_t s = (size_t)c.pos[t] * w;
                int add = (c.sgn[t] * sgn) > 0;
                for (i = 0U; i < tot - s; i++) {
                    ref[s + i] = add ? (uint16_t)(ref[s + i] + in[i])
                                     : (uint16_t)(ref[s + i] - in[i]);
                }
                for (i = 0U; i < s; i++) {
                    ref[i] = add ? (uint16_t)(ref[i] - in[tot - s + i])
                                 : (uint16_t)(ref[i] + in[tot - s + i]);
                }
            }
            tpc_chal_mul_acc_u16(acc, &c, in, w, sgn);
            CHECK(memcmp(acc, ref, tot * sizeof(uint16_t)) == 0,
                  "tpc_chal_mul_acc_u16 mismatch");
        }
    }

    /* Full-weight ML-DSA-44/65/87 sampled challenges on random inputs. */
    {
        static const tpc_level_t levels[3] = {TPC_LEVEL_44, TPC_LEVEL_65,
                                              TPC_LEVEL_87};
        uint8_t ctilde[TPC_MAX_CTILDE_BYTES];
        uint64_t state = 0x517CC1B727220A95ULL;
        size_t li;
        for (li = 0U; li < 3U; li++) {
            const tpc_params_t *p = tpc_params_get(levels[li]);
            tpc_chal_t cr;
            for (i = 0U; i < sizeof(ctilde); i++) {
                ctilde[i] = (uint8_t)(li * 53U + i * 17U + 9U);
            }
            tpc_fips_sample_in_ball(&cr, p, ctilde);
            for (wi = 0U; wi < sizeof(widths) / sizeof(widths[0]); wi++) {
                size_t w = widths[wi];
                size_t tot = TPC_N * w;
                for (sgn = -1; sgn <= 1; sgn += 2) {
                    for (i = 0U; i < tot; i++) {
                        state = state * 6364136223846793005ULL + 1ULL;
                        acc[i] = ref[i] = (uint16_t)(state >> 48);
                        state = state * 6364136223846793005ULL + 1ULL;
                        in[i] = (uint16_t)(state >> 48);
                    }
                    /* Include edge value 0x8000 (self-inverse negation).
                     */
                    in[0] = 0x8000U;
                    in[tot - 1U] = 0xFFFFU;
                    for (t = 0U; t < cr.w; t++) {
                        size_t s = (size_t)cr.pos[t] * w;
                        int add = (cr.sgn[t] * sgn) > 0;
                        for (i = 0U; i < tot - s; i++) {
                            ref[s + i] =
                                add ? (uint16_t)(ref[s + i] + in[i])
                                    : (uint16_t)(ref[s + i] - in[i]);
                        }
                        for (i = 0U; i < s; i++) {
                            ref[i] =
                                add ? (uint16_t)(ref[i] - in[tot - s + i])
                                    : (uint16_t)(ref[i] + in[tot - s + i]);
                        }
                    }
                    tpc_chal_mul_acc_u16(acc, &cr, in, w, sgn);
                    CHECK(
                        memcmp(acc, ref, tot * sizeof(uint16_t)) == 0,
                        "tpc_chal_mul_acc_u16 sampled challenge mismatch");
                }
            }
        }
    }
}

/*
 * Multi-lane SHAKE must equal the single-lane function on every lane, for
 * every input length class (empty, partial block, block boundary, several
 * blocks): SIMD and portable builds of the two parties must agree.
 */
static void test_shake_multilane(void)
{
    static const size_t lens[] = {0U,   1U,   135U, 136U, 137U,
                                  167U, 168U, 169U, 300U, 1000U};
    uint8_t in[8][1000];
    size_t li;
    unsigned int j;
    size_t k;

    for (j = 0U; j < 8U; j++) {
        for (k = 0U; k < sizeof(in[j]); k++) {
            in[j][k] = (uint8_t)(37U * j + 11U * k + (k >> 7));
        }
    }
    for (li = 0U; li < sizeof(lens) / sizeof(lens[0]); li++) {
        const size_t len = lens[li];
        const uint8_t *ip[8];
        uint8_t o256[8][TPC_SHAKE256_RATE];
        uint8_t *op256[8];
        uint8_t o128[8][3U * TPC_SHAKE128_RATE];
        uint8_t *op128[8];
        uint8_t ref[3U * TPC_SHAKE128_RATE];
        tpc_shake128x8_t x8;

        for (j = 0U; j < 8U; j++) {
            ip[j] = in[j];
            op256[j] = o256[j];
            op128[j] = o128[j];
        }
        tpc_shake256x8(op256, TPC_SHAKE256_RATE, ip, len);
        tpc_shake128x8_absorb_once(&x8, ip, len);
        tpc_shake128x8_squeezeblocks(op128, 3U, &x8);
        tpc_shake128x8_release(&x8);
        for (j = 0U; j < 8U; j++) {
            tpc_shake256(ref, TPC_SHAKE256_RATE, in[j], len);
            CHECK(memcmp(ref, o256[j], TPC_SHAKE256_RATE) == 0,
                  "shake256x8 lane differs from shake256");
            tpc_shake128(ref, sizeof(ref), in[j], len);
            CHECK(memcmp(ref, o128[j], sizeof(ref)) == 0,
                  "shake128x8 lane differs from shake128");
        }
        {
            uint8_t a[4][64];
            tpc_shake256x4(a[0], a[1], a[2], a[3], 64U, in[0], in[1],
                           in[2], in[3], len);
            for (j = 0U; j < 4U; j++) {
                tpc_shake256(ref, 64U, in[j], len);
                CHECK(memcmp(ref, a[j], 64U) == 0,
                      "shake256x4 lane differs from shake256");
            }
        }
    }
}

int main(void)
{
    test_shake_multilane();
    test_poly();
    test_prg();
    test_oracle();
    test_chal_mul_u16();
    test_bshare();
    printf(
        "test_primitives: PASS (poly + prg + oracle + chal + bshare)\n");
    return 0;
}
