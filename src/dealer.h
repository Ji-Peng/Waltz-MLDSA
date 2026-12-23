/*
 * TRUSTED DEALER: a test and benchmark stand-in for the preprocessing
 * protocol. It is NOT a secure preprocessing protocol. It runs in the
 * process of both parties and knows all their secrets.
 *
 * It outputs, per attempt and per party, exactly the material the
 * preprocessing functionality delivers to the online phase:
 *   - additive shares of a nonce y uniform in [-gamma1 + 1, gamma1]^{lN}
 *     modulo q;
 *   - authenticated Boolean shares of the bits of w1 = HighBits(A y);
 *   - per gate, uniform mask shares r^0_j, r^1_j modulo 2^n with
 *     Galois-ring commitments (prover MACs, verifier keys);
 *   - per gate, the D strings sigma^i_j[x], XOR-shares of
 *     F_j[x] (Delta_0 xor Delta_1) of the comparison table
 *     F_j[x] = K_j xor [x < alpha_j mod D].
 * The nonce is produced along the value-level path of the preprocessing
 * circuit (a random nonce encoding, the second party's input of a uniform
 * share modulo q, the 23-bit modular subtraction, the inputs of A y^0 and
 * -A y^1), including the exact range flags [x >= q] on every private
 * input modulo q, so that the effect of an out-of-range input can be
 * shown.
 *
 * Key setup: the dealer takes a FIPS 204 key from mldsa-native, shares s1
 * modulo q and (s1, s2) modulo 2^n, and commits to the shares modulo 2^n.
 */

#ifndef TPC_DEALER_H
#define TPC_DEALER_H

#include <stddef.h>
#include <stdint.h>

#include "tpc.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tpc_dealer tpc_dealer_t;

/*
 * Inputs a corrupted party may choose in the preprocessing (tests only).
 */
typedef struct {
    /*
     * If set, replaces the second party's input R (l N values of 23 bits;
     * honest: uniform on [0, q)) that becomes its nonce share.
     */
    void (*p1_nonce_input)(void *ctx, uint32_t *R, size_t len);
    void *ctx;
    /*
     * Demonstration only: skip the range flags of the private inputs
     * modulo q. With the flags, an input >= q is fatal for the pairing.
     */
    int skip_range_flags;
    /* If non-NULL, receives the l N nonce values the z gates test. */
    int32_t *gate_nonce_out;
} tpc_dealer_opts_t;

/* Create a dealer for parameter set p, seeded from 32 bytes. */
tpc_dealer_t *tpc_dealer_new(const tpc_params_t *p,
                             const uint8_t seed[32]);

void tpc_dealer_free(tpc_dealer_t *d);

/*
 * Pairing setup and key generation for P0, P1: pid, global keys Delta_i,
 * Galois-ring keys Lambda, a FIPS 204 key pair from key_seed (mldsa-native
 * KeyGen_internal), key shares and their commitments. If sk_out is
 * non-NULL it receives the FIPS 204 secret key (tests only).
 * Returns 0 on success.
 */
int tpc_dealer_keygen(tpc_dealer_t *d, tpc_party_t *p0, tpc_party_t *p1,
                      const uint8_t key_seed[32], uint8_t *sk_out);

/*
 * Prepare one attempt for both parties; its fresh index is written to
 * *att_out. Returns 0 on success, or -1 if a range flag was 1 (or memory
 * ran out): then both parties are retired.
 */
int tpc_dealer_prepare(tpc_dealer_t *d, tpc_party_t *p0, tpc_party_t *p1,
                       uint32_t *att_out, const tpc_dealer_opts_t *opts);

/*
 * Key generation without pairing values or commitments: the FIPS 204 key,
 * the public values and the shares of s1 modulo q are written into both
 * parties; the shares of (s1 || s2) modulo 2^n (G values each) into sn0
 * and sn1, to be committed by the caller. Returns 0 on success.
 */
int tpc_dealer_key_shares(tpc_dealer_t *d, tpc_party_t *p0,
                          tpc_party_t *p1, const uint8_t key_seed[32],
                          uint8_t *sk_out, uint16_t *sn0, uint16_t *sn1);

/*
 * Value-level outputs of the preprocessing circuit for one attempt (all
 * in the clear; tests only).
 */
typedef struct {
    /* l N nonce shares modulo q (y = y0 + y1 mod q) */
    int32_t *y0;
    int32_t *y1;
    /* k N coefficients of w1 = HighBits(A y) */
    int32_t *w1;
    /* G thresholds and directions of the comparison gates */
    uint32_t *thr;
    uint32_t *dir;
    /* l N: the nonce y itself (centred) */
    int32_t *nonce;
} tpc_dealer_values_t;

/*
 * Values of one attempt (after tpc_dealer_keygen or
 * tpc_dealer_key_shares). Returns 0, -2 if a range flag was 1, -1 on other
 * errors.
 */
int tpc_dealer_values(tpc_dealer_t *d, tpc_dealer_values_t *v,
                      const tpc_dealer_opts_t *opts);
void tpc_dealer_values_free(tpc_dealer_values_t *v);

/* len bytes of the dealer's randomness. */
void tpc_dealer_random(tpc_dealer_t *d, void *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* TPC_DEALER_H */
