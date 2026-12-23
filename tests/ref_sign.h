/*
 * Reference FIPS 204 signing iteration on a given nonce, shared by the
 * end-to-end tests.
 */

#ifndef TPC_TESTS_REF_SIGN_H
#define TPC_TESTS_REF_SIGN_H

#include <string.h>

#include "fips204.h"
#include "tpc.h"

typedef struct {
    tpc_poly_t a_ntt[TPC_MAX_K * TPC_MAX_L];
    int32_t s1[TPC_MAX_L * TPC_N];
    int32_t s2[TPC_MAX_K * TPC_N];
    int32_t t0[TPC_MAX_K * TPC_N];
    uint8_t tr[64];
} ref_key_t;

/*
 * One iteration of FIPS 204 signing with nonce y (centred). Returns 1 and
 * writes sig if the iteration produces a signature, 0 otherwise.
 */
static inline int reference_attempt(const tpc_params_t *p, const ref_key_t *key,
                             const int32_t *y, const uint8_t mu[64],
                             uint8_t *sig)
{
    int32_t w[TPC_MAX_K * TPC_N];
    int32_t w1[TPC_MAX_K * TPC_N];
    int32_t w0[TPC_MAX_K * TPC_N];
    int32_t z[TPC_MAX_L * TPC_N];
    int32_t cs[TPC_N];
    int32_t ct0[TPC_N];
    uint8_t h[TPC_MAX_K * TPC_N];
    uint8_t w1enc[TPC_MAX_K * TPC_N];
    uint8_t ctilde[TPC_MAX_CTILDE_BYTES];
    tpc_chal_t c;
    size_t lN = p->l * TPC_N;
    size_t kN = p->k * TPC_N;
    size_t i;
    size_t r;
    size_t m;
    size_t wt = 0U;

    tpc_fips_matvec(w, key->a_ntt, y, p);
    for (i = 0U; i < kN; i++) {
        tpc_fips_decompose(w[i], p->gamma2, &w1[i], &w0[i]);
    }
    tpc_fips_w1_encode(w1enc, w1, p);
    tpc_fips_h2(ctilde, p->ctilde_bytes, mu, 64U, w1enc,
                kN * p->w1_bits / 8U);
    tpc_fips_sample_in_ball(&c, p, ctilde);
    for (r = 0U; r < p->l; r++) {
        tpc_chal_mul_i32(cs, &c, key->s1 + r * TPC_N);
        for (m = 0U; m < TPC_N; m++) {
            z[r * TPC_N + m] = y[r * TPC_N + m] + cs[m];
        }
    }
    for (i = 0U; i < lN; i++) {
        if (z[i] >= p->gamma1 - p->beta || -z[i] >= p->gamma1 - p->beta) {
            return 0;
        }
    }
    for (r = 0U; r < p->k; r++) {
        tpc_chal_mul_i32(cs, &c, key->s2 + r * TPC_N);
        tpc_chal_mul_i32(ct0, &c, key->t0 + r * TPC_N);
        for (m = 0U; m < TPC_N; m++) {
            size_t j = r * TPC_N + m;
            int32_t v = tpc_mod_q((int64_t)w[j] - cs[m]);
            int32_t hi;
            int32_t lo;
            tpc_fips_decompose(v, p->gamma2, &hi, &lo);
            if (lo >= p->gamma2 - p->beta || -lo >= p->gamma2 - p->beta ||
                ct0[m] >= p->gamma2 || -ct0[m] >= p->gamma2) {
                return 0;
            }
            h[j] = (uint8_t)tpc_fips_make_hint(
                tpc_mod_q(-(int64_t)ct0[m]),
                tpc_mod_q((int64_t)v + ct0[m]), p->gamma2);
            wt += h[j];
        }
    }
    if (wt > p->omega) {
        return 0;
    }
    return tpc_fips_sig_encode(sig, ctilde, z, h, p) == 0;
}

#endif /* TPC_TESTS_REF_SIGN_H */
