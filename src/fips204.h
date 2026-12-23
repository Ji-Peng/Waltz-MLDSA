/*
 * FIPS 204 building blocks used by the two-party signing protocol:
 * challenge sampling, rounding, hints, encodings, key decoding, the
 * matrix A, and dispatch to mldsa-native's key generation and unmodified
 * verification for ML-DSA-44/65/87.
 */

#ifndef TPC_FIPS204_H
#define TPC_FIPS204_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"
#include "poly.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Sparse challenge polynomial c with w nonzero coefficients in {-1, 1}. */
typedef struct {
    size_t w;
    uint16_t pos[TPC_MAX_TAU];
    int8_t sgn[TPC_MAX_TAU];
} tpc_chal_t;

/* out = SHAKE256(a || b), outlen bytes. Either input may be empty. */
void tpc_fips_h2(uint8_t *out, size_t outlen, const uint8_t *a,
                 size_t alen, const uint8_t *b, size_t blen);

/* SampleInBall (FIPS 204 Algorithm 29) on the full c~ string. */
void tpc_fips_sample_in_ball(tpc_chal_t *c, const tpc_params_t *p,
                             const uint8_t *ctilde);

/*
 * out = c * in in Z[X] / (X^N + 1), exact over the integers. Requires
 * |in[m]| < 2^31 / (weight of c).
 */
void tpc_chal_mul_i32(int32_t *out, const tpc_chal_t *c,
                      const int32_t *in);

/*
 * acc += sgn * (c * in) in (Z_{2^16})^width [X] / (X^N + 1): `in` and
 * `acc` hold N elements of `width` uint16 each (element m at offset
 * m * width). sgn is +1 or -1.
 */
void tpc_chal_mul_acc_u16(uint16_t *acc, const tpc_chal_t *c,
                          const uint16_t *in, size_t width, int sgn);

/* Decompose (FIPS 204 Algorithm 36) of r in [0, q). */
void tpc_fips_decompose(int32_t r, int32_t gamma2, int32_t *r1,
                        int32_t *r0);

/* HighBits of r in [0, q). */
int32_t tpc_fips_highbits(int32_t r, int32_t gamma2);

/*
 * MakeHint(z, r) for z, r in [0, q): 1 iff HighBits(r) != HighBits(r + z).
 */
int tpc_fips_make_hint(int32_t z, int32_t r, int32_t gamma2);

/* w1Encode of k N coefficients; writes k N w1_bits / 8 bytes. */
void tpc_fips_w1_encode(uint8_t *out, const int32_t *w1,
                        const tpc_params_t *p);

/*
 * sigEncode(c~, z, h): z holds l N centred coefficients with
 * |z| < gamma1, h holds k N bits (one byte each). Returns -1 if the hint
 * weight exceeds omega, 0 otherwise.
 */
int tpc_fips_sig_encode(uint8_t *sig, const uint8_t *ctilde,
                        const int32_t *z, const uint8_t *h,
                        const tpc_params_t *p);

/* Decode the response z (l N centred coefficients) from a signature. */
void tpc_fips_sig_decode_z(int32_t *z, const uint8_t *sig,
                           const tpc_params_t *p);

/*
 * skDecode: rho (32 B), tr (64 B), s1 (l N), s2 (k N), t0 (k N), all
 * coefficients centred.
 */
void tpc_fips_sk_decode(uint8_t rho[32], uint8_t tr[64], int32_t *s1,
                        int32_t *s2, int32_t *t0, const uint8_t *sk,
                        const tpc_params_t *p);

/* pkDecode: rho (32 B), t1 (k N coefficients in [0, 2^10)). */
void tpc_fips_pk_decode(uint8_t rho[32], int32_t *t1, const uint8_t *pk,
                        const tpc_params_t *p);

/* ExpandA: k x l matrix in NTT form, row-major. */
void tpc_fips_expand_a(tpc_poly_t *a_ntt, const uint8_t rho[32],
                       const tpc_params_t *p);

/* out = A in mod q (canonical); in holds l N coefficients, any sign. */
void tpc_fips_matvec(int32_t *out, const tpc_poly_t *a_ntt,
                     const int32_t *in, const tpc_params_t *p);

/* KeyGen_internal of mldsa-native from a 32-byte seed. Returns 0 on
 * success. */
int tpc_fips_keypair(const tpc_params_t *p, uint8_t *pk, uint8_t *sk,
                     const uint8_t seed[32]);

/*
 * Unmodified ML-DSA.Verify of mldsa-native (pure ML-DSA with context
 * string ctx). Returns 1 if the signature is valid, 0 otherwise.
 */
int tpc_fips_verify(const tpc_params_t *p, const uint8_t *sig,
                    const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                    size_t ctxlen, const uint8_t *pk);

#ifdef __cplusplus
}
#endif

#endif /* TPC_FIPS204_H */
