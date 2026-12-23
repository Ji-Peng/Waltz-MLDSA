/*
 * TEST STAND-IN for the Boolean preprocessing circuit. It is NOT secure:
 * it runs in the process of both parties, knows both global keys and all
 * circuit values. It produces, for both parties, the circuit outputs that
 * tpc_off_prepare consumes (tpc_off_attempt_in_t): the nonce shares and
 * the authenticated w1 bits, uniform mask shares r^0, r^1, and the
 * authenticated wires alpha[0 .. n-2] and K of every gate with
 * alpha = r^0 + r^1 + thr mod 2^n, K = alpha[n-1] xor dir, all under the
 * global keys of the real Boolean backend. The value-level path is the
 * trusted dealer's (dealer.h).
 *
 * A circuit evaluator replaces this file: it fills the same structure
 * from its own wires.
 */

#ifndef TPC_OFFLINE_STANDIN_H
#define TPC_OFFLINE_STANDIN_H

#include "dealer.h"
#include "offline.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Circuit outputs of one attempt for P_0 (in[0]) and P_1 (in[1]) with
 * global keys delta[0], delta[1]. The mask-bit wires in[i].mask are left
 * empty (each party inputs them with tpc_off_input_masks). If nonce_out is
 * non-NULL it receives the l N nonce values. Returns 0, or -1 (-2 if a
 * range flag of the circuit was 1).
 */
int tpc_standin_attempt(tpc_dealer_t *d, const tpc_params_t *p,
                        const tpc_block128_t delta[2],
                        tpc_off_attempt_in_t in[2], int32_t *nonce_out,
                        const tpc_dealer_opts_t *opts);

#ifdef __cplusplus
}
#endif

#endif /* TPC_OFFLINE_STANDIN_H */
