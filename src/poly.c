/*
 * Polynomial arithmetic over R_q = Z_q[X] / (X^256 + 1) using
 * mldsa-native.
 */

#include "poly.h"

#include <string.h>

#include "src/poly.h"

_Static_assert(MLDSA_N == TPC_N, "Ring degree mismatch with mldsa-native");
_Static_assert(MLDSA_Q == TPC_Q, "Modulus mismatch with mldsa-native");
_Static_assert(sizeof(tpc_poly_t) == sizeof(mld_poly),
               "tpc_poly_t size must match mld_poly");

static void poly_to_mld(mld_poly *dst, const tpc_poly_t *src)
{
    size_t i;
    for (i = 0U; i < TPC_N; i++) {
        dst->coeffs[i] = tpc_mod_q((int64_t)src->coeffs[i]);
    }
}

static void poly_copy_raw_to_mld(mld_poly *dst, const tpc_poly_t *src)
{
    memcpy(dst->coeffs, src->coeffs, sizeof(dst->coeffs));
}

static void mld_copy_raw_to_poly(tpc_poly_t *dst, const mld_poly *src)
{
    memcpy(dst->coeffs, src->coeffs, sizeof(dst->coeffs));
}

void tpc_poly_zero(tpc_poly_t *r)
{
    memset(r->coeffs, 0, sizeof(r->coeffs));
}

void tpc_poly_reduce_canonical(tpc_poly_t *a)
{
    size_t i;
    for (i = 0U; i < TPC_N; i++) {
        a->coeffs[i] = tpc_mod_q((int64_t)a->coeffs[i]);
    }
}

void tpc_poly_add(tpc_poly_t *r, const tpc_poly_t *a, const tpc_poly_t *b)
{
    size_t i;
    for (i = 0U; i < TPC_N; i++) {
        int32_t ca = tpc_mod_q((int64_t)a->coeffs[i]);
        int32_t cb = tpc_mod_q((int64_t)b->coeffs[i]);
        r->coeffs[i] = tpc_add_mod(ca, cb);
    }
}

void tpc_poly_sub(tpc_poly_t *r, const tpc_poly_t *a, const tpc_poly_t *b)
{
    size_t i;
    for (i = 0U; i < TPC_N; i++) {
        int32_t ca = tpc_mod_q((int64_t)a->coeffs[i]);
        int32_t cb = tpc_mod_q((int64_t)b->coeffs[i]);
        r->coeffs[i] = tpc_sub_mod(ca, cb);
    }
}

void tpc_poly_neg(tpc_poly_t *r, const tpc_poly_t *a)
{
    size_t i;
    for (i = 0U; i < TPC_N; i++) {
        int32_t ca = tpc_mod_q((int64_t)a->coeffs[i]);
        r->coeffs[i] = (ca == 0) ? 0 : (TPC_Q - ca);
    }
}

void tpc_poly_scale(tpc_poly_t *r, const tpc_poly_t *a, int32_t c)
{
    size_t i;
    int32_t cc = tpc_mod_q((int64_t)c);
    for (i = 0U; i < TPC_N; i++) {
        r->coeffs[i] = tpc_mul_mod(a->coeffs[i], cc);
    }
}

void tpc_poly_ntt(tpc_poly_t *a)
{
    mld_poly tmp;
    poly_to_mld(&tmp, a);
    mld_poly_ntt(&tmp);
    mld_copy_raw_to_poly(a, &tmp);
}

void tpc_poly_invntt_tomont(tpc_poly_t *a)
{
    mld_poly tmp;
    poly_copy_raw_to_mld(&tmp, a);
    mld_poly_reduce(&tmp);
    mld_poly_invntt_tomont(&tmp);
    mld_poly_caddq(&tmp);
    mld_copy_raw_to_poly(a, &tmp);
}

void tpc_poly_pointwise_mont(tpc_poly_t *r, const tpc_poly_t *a,
                             const tpc_poly_t *b)
{
    mld_poly ma;
    mld_poly mb;
    poly_copy_raw_to_mld(&ma, a);
    poly_copy_raw_to_mld(&mb, b);
    mld_poly_pointwise_montgomery(&ma, &mb);
    mld_copy_raw_to_poly(r, &ma);
}

void tpc_poly_mul(tpc_poly_t *r, const tpc_poly_t *a, const tpc_poly_t *b)
{
    mld_poly ma;
    mld_poly mb;
    poly_to_mld(&ma, a);
    poly_to_mld(&mb, b);
    mld_poly_ntt(&ma);
    mld_poly_ntt(&mb);
    mld_poly_pointwise_montgomery(&ma, &mb);
    mld_poly_invntt_tomont(&ma);
    mld_poly_caddq(&ma);
    mld_copy_raw_to_poly(r, &ma);
}

void tpc_poly_mul_ntt(tpc_poly_t *r, const tpc_poly_t *a_ntt,
                      const tpc_poly_t *b)
{
    mld_poly ma;
    mld_poly mb;
    poly_copy_raw_to_mld(&ma, a_ntt);
    poly_to_mld(&mb, b);
    mld_poly_ntt(&mb);
    mld_poly_pointwise_montgomery(&ma, &mb);
    mld_poly_invntt_tomont(&ma);
    mld_poly_caddq(&ma);
    mld_copy_raw_to_poly(r, &ma);
}

void tpc_poly_mac_ntt(tpc_poly_t *acc_ntt, const tpc_poly_t *a_ntt,
                      const tpc_poly_t *b_ntt)
{
    mld_poly prod;
    mld_poly mb;
    mld_poly acc;
    poly_copy_raw_to_mld(&prod, a_ntt);
    poly_copy_raw_to_mld(&mb, b_ntt);
    poly_copy_raw_to_mld(&acc, acc_ntt);
    mld_poly_pointwise_montgomery(&prod, &mb);
    mld_poly_add(&acc, &prod);
    mld_poly_reduce(&acc);
    mld_copy_raw_to_poly(acc_ntt, &acc);
}

void tpc_poly_uniform_ntt(tpc_poly_t *a_ntt,
                          const uint8_t rho[TPC_SEED_BYTES], uint8_t row,
                          uint8_t col)
{
    uint8_t seed[MLDSA_SEEDBYTES + 2];
    mld_poly tmp;
    memcpy(seed, rho, TPC_SEED_BYTES);
    seed[TPC_SEED_BYTES] = col;
    seed[TPC_SEED_BYTES + 1U] = row;
    mld_poly_uniform(&tmp, seed);
#if defined(MLD_USE_NATIVE_NTT_CUSTOM_ORDER)
    /* The native NTT works in its own coefficient order; sampled entries
     * are given in bit-reversed order and must be permuted to match. */
    mld_poly_permute_bitrev_to_custom(tmp.coeffs);
#endif
    mld_copy_raw_to_poly(a_ntt, &tmp);
}

int32_t tpc_poly_inf_norm(const tpc_poly_t *a)
{
    size_t i;
    int32_t best = 0;
    for (i = 0U; i < TPC_N; i++) {
        int32_t c = tpc_center_q(a->coeffs[i]);
        int32_t mag = (c < 0) ? -c : c;
        if (mag > best) {
            best = mag;
        }
    }
    return best;
}

int tpc_poly_equal(const tpc_poly_t *a, const tpc_poly_t *b)
{
    size_t i;
    for (i = 0U; i < TPC_N; i++) {
        if (tpc_mod_q((int64_t)a->coeffs[i]) !=
            tpc_mod_q((int64_t)b->coeffs[i])) {
            return 0;
        }
    }
    return 1;
}
