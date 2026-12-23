/*
 * In-process driver: runs one signing request of both parties in two
 * threads over a connected transport pair (pipes or TCP loopback).
 */

#ifndef TPC_RUNNER_H
#define TPC_RUNNER_H

#include <stddef.h>
#include <stdint.h>

#include "tpc.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    tpc_party_t *P[2];
    tpc_net_t *net[2];
    const uint8_t *msg;
    size_t msglen;
    const uint8_t *ctx;
    size_t ctxlen;
    /* Attempts of each party's request (normally the same list). */
    const uint32_t *atts[2];
    size_t K;
    /* Outputs. */
    uint8_t sig[2][TPC_MAX_SIG_BYTES];
    int rc[2];
    size_t chosen[2];
    uint64_t ns[2];
} tpc_pair_req_t;

/*
 * Run tpc_sign for both parties concurrently. A party whose call returns
 * TPC_ABORT closes its transport, so that the peer is not left waiting.
 * Returns 0 if both threads ran, -1 on a thread error.
 */
int tpc_pair_sign(tpc_pair_req_t *r);

#ifdef __cplusplus
}
#endif

#endif /* TPC_RUNNER_H */
