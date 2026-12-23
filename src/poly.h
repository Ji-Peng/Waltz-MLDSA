/*
 * Polynomial arithmetic over R_q = Z_q[X] / (X^256 + 1) with q = 8380417,
 * backed by mldsa-native's NTT and pointwise Montgomery multiplication.
 */

#ifndef TPC_POLY_H
#define TPC_POLY_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Polynomial in R_q = Z_q[X] / (X^256 + 1).
 * 32-byte aligned to match mldsa-native's SIMD alignment requirements.
 */
typedef struct {
    _Alignas(32) int32_t coeffs[TPC_N];
} tpc_poly_t;

/* Canonical representative of `a` in [0, q - 1]. */
static inline int32_t tpc_mod_q(int64_t a)
{
    int64_t r = a % (int64_t)TPC_Q;
    if (r < 0) {
        r += (int64_t)TPC_Q;
    }
    return (int32_t)r;
}

/* Addition mod q for canonical inputs a, b in [0, q - 1]. */
static inline int32_t tpc_add_mod(int32_t a, int32_t b)
{
    int32_t s = a + b;
    if (s >= TPC_Q) {
        s -= TPC_Q;
    }
    return s;
}

/* Subtraction mod q for canonical inputs a, b in [0, q - 1]. */
static inline int32_t tpc_sub_mod(int32_t a, int32_t b)
{
    int32_t d = a - b;
    if (d < 0) {
        d += TPC_Q;
    }
    return d;
}

/* Multiplication mod q for arbitrary int32 inputs; returns [0, q - 1]. */
static inline int32_t tpc_mul_mod(int32_t a, int32_t b)
{
    return tpc_mod_q((int64_t)a * (int64_t)b);
}

/* Centered representative in [-(q - 1) / 2, (q - 1) / 2] for a in [0, q -
 * 1]. */
static inline int32_t tpc_center_q(int32_t a)
{
    int32_t r = tpc_mod_q((int64_t)a);
    if (r > (TPC_Q - 1) / 2) {
        r -= TPC_Q;
    }
    return r;
}

/* Set all coefficients of `r` to zero. */
void tpc_poly_zero(tpc_poly_t *r);

/* Reduce every coefficient of `a` to canonical [0, q - 1]. */
void tpc_poly_reduce_canonical(tpc_poly_t *a);

/* r = a + b mod q, canonical in [0, q - 1]. Aliasing is permitted. */
void tpc_poly_add(tpc_poly_t *r, const tpc_poly_t *a, const tpc_poly_t *b);

/* r = a - b mod q, canonical in [0, q - 1]. Aliasing is permitted. */
void tpc_poly_sub(tpc_poly_t *r, const tpc_poly_t *a, const tpc_poly_t *b);

/* r = -a mod q, canonical in [0, q - 1]. Aliasing is permitted. */
void tpc_poly_neg(tpc_poly_t *r, const tpc_poly_t *a);

/* r = c * a mod q, canonical in [0, q - 1]. Aliasing is permitted. */
void tpc_poly_scale(tpc_poly_t *r, const tpc_poly_t *a, int32_t c);

/*
 * In-place forward NTT using mldsa-native.
 * Input coefficients are reduced mod q before transforming.
 */
void tpc_poly_ntt(tpc_poly_t *a);

/*
 * In-place inverse NTT with 2^32 Montgomery scaling using mldsa-native.
 * Expects coefficients bounded by |a[i]| < q (such as output of
 * tpc_poly_pointwise_mont) and writes canonical coefficients in [0, q -
 * 1].
 */
void tpc_poly_invntt_tomont(tpc_poly_t *a);

/*
 * Pointwise Montgomery multiplication in the NTT domain:
 * r[i] = a[i] * b[i] * 2^{-32} mod q, with |r[i]| < q.
 * Aliasing is permitted.
 */
void tpc_poly_pointwise_mont(tpc_poly_t *r, const tpc_poly_t *a,
                             const tpc_poly_t *b);

/*
 * Full negacyclic polynomial multiplication in R_q using mldsa-native's
 * NTT: r = a * b mod (X^256 + 1, q), canonical in [0, q - 1].
 * Aliasing is permitted.
 */
void tpc_poly_mul(tpc_poly_t *r, const tpc_poly_t *a, const tpc_poly_t *b);

/*
 * Multiply an NTT-domain polynomial `a_ntt` by a normal-domain polynomial
 * `b`, returning the normal-domain product in canonical [0, q - 1].
 * Aliasing is permitted.
 */
void tpc_poly_mul_ntt(tpc_poly_t *r, const tpc_poly_t *a_ntt,
                      const tpc_poly_t *b);

/*
 * Accumulate into an NTT-domain accumulator (in Montgomery-scaled domain):
 * acc_ntt += a_ntt * b_ntt * 2^{-32}, reduced to |acc_ntt[i]| < q.
 * After summing terms, call tpc_poly_invntt_tomont(acc_ntt) to recover
 * sum_j (a_j * b_j) in normal canonical domain.
 */
void tpc_poly_mac_ntt(tpc_poly_t *acc_ntt, const tpc_poly_t *a_ntt,
                      const tpc_poly_t *b_ntt);

/*
 * Sample a uniform NTT-domain matrix entry A[row][col] from `rho` using
 * FIPS 204 RejNTTPoly via mldsa-native (including native NTT ordering).
 */
void tpc_poly_uniform_ntt(tpc_poly_t *a_ntt,
                          const uint8_t rho[TPC_SEED_BYTES], uint8_t row,
                          uint8_t col);

/* Infinity norm: max_i |center_q(a[i])|. */
int32_t tpc_poly_inf_norm(const tpc_poly_t *a);

/* Return 1 if a == b (mod q) in all 256 coefficients, 0 otherwise. */
int tpc_poly_equal(const tpc_poly_t *a, const tpc_poly_t *b);

#ifdef __cplusplus
}
#endif

#endif /* TPC_POLY_H */
