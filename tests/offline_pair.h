/*
 * Two parties of one process for the preprocessing tests and benchmark:
 * an offline transport (TCP on the loopback interface) and an online
 * transport (pipes), pairing setup and key commitments with the real
 * protocol, and the circuit stand-in for the attempt inputs.
 */

#ifndef TPC_TESTS_OFFLINE_PAIR_H
#define TPC_TESTS_OFFLINE_PAIR_H

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dealer.h"
#include "net.h"
#include "offline/offline.h"
#include "offline/standin.h"
#include "ref_sign.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif
#include "tpc.h"

typedef struct {
    const tpc_params_t *p;
    tpc_off_opts_t opts;
    size_t test_small_batch;
    tpc_net_t net[2];
    tpc_net_t onl[2];
    int listen_fd;
    uint16_t port;
    tpc_off_t *o[2];
    tpc_party_t *P[2];
    tpc_dealer_t *d;
    ref_key_t key;
    uint16_t sn[2][(TPC_MAX_L + TPC_MAX_K) * TPC_N];
    /* per-phase arguments */
    size_t A;
    tpc_off_attempt_in_t *in[2];
    uint32_t *atts[2];
    uint64_t ns[2];
} pairing_t;

typedef int (*phase_fn)(pairing_t *pr, int i);

typedef struct {
    pairing_t *pr;
    int i;
    phase_fn fn;
    int rc;
} phase_slot_t;

static inline void *phase_main(void *v)
{
    phase_slot_t *s = (phase_slot_t *)v;
    uint64_t t0 = tpc_net_now_ns();
    s->rc = s->fn(s->pr, s->i);
    s->pr->ns[s->i] = tpc_net_now_ns() - t0;
    if (s->rc != 0) {
        /* an aborting party closes its transport so that the peer is not
         * left waiting */
        tpc_net_close(&s->pr->net[s->i]);
    }
    return NULL;
}

/* Run fn for both parties concurrently; rc[i] receives P_i's result. */
static inline int run_phase(pairing_t *pr, phase_fn fn, int rc[2])
{
    phase_slot_t s[2];
    pthread_t th[2];
    int i;
    for (i = 0; i < 2; i++) {
        s[i].pr = pr;
        s[i].i = i;
        s[i].fn = fn;
        s[i].rc = -1;
        if (pthread_create(&th[i], NULL, phase_main, &s[i]) != 0) {
            return -1;
        }
    }
    for (i = 0; i < 2; i++) {
        pthread_join(th[i], NULL);
        rc[i] = s[i].rc;
    }
    return 0;
}

static inline int phase_connect(pairing_t *pr, int i)
{
    if (i == 0) {
        return tpc_net_tcp_accept(&pr->net[0], pr->listen_fd, 0U);
    }
    return tpc_net_tcp_connect(&pr->net[1], "127.0.0.1", pr->port, 1U, 0U);
}

static inline int phase_setup(pairing_t *pr, int i)
{
    pr->o[i] = tpc_off_new(pr->p, (uint8_t)i, &pr->net[i], &pr->opts);
    if (pr->o[i] == NULL) {
        return -1;
    }
#ifdef TPC_TESTING
    if (pr->test_small_batch > 0U) {
        tpc_test_off_allow_small_batch(pr->o[i], pr->test_small_batch);
    }
#endif
    return 0;
}

static inline int phase_key(pairing_t *pr, int i)
{
    return tpc_off_commit_key(pr->o[i], pr->P[i], pr->sn[i]);
}

static inline int phase_keygen_real(pairing_t *pr, int i)
{
    return tpc_off_keygen(pr->o[i], pr->P[i]);
}

static inline int phase_prepare_real(pairing_t *pr, int i)
{
    return tpc_off_prepare_group(pr->o[i], pr->P[i], pr->A, pr->atts[i]);
}

/* Prepare A attempts with the real offline circuit evaluator. */
static inline int pairing_prepare_real(pairing_t *pr, size_t A,
                                       uint32_t *atts, int rc[2])
{
    int b;
    for (b = 0; b < 2; b++) {
        pr->atts[b] = (uint32_t *)calloc(A, sizeof(uint32_t));
        if (pr->atts[b] == NULL) {
            free(pr->atts[0]);
            free(pr->atts[1]);
            pr->atts[0] = pr->atts[1] = NULL;
            return -1;
        }
    }
    pr->A = A;
    if (run_phase(pr, phase_prepare_real, rc) != 0) {
        free(pr->atts[0]);
        free(pr->atts[1]);
        pr->atts[0] = pr->atts[1] = NULL;
        return -1;
    }
    if (rc[0] == 0 && rc[1] == 0 && atts != NULL) {
        memcpy(atts, pr->atts[0], A * sizeof(uint32_t));
    }
    free(pr->atts[0]);
    free(pr->atts[1]);
    pr->atts[0] = pr->atts[1] = NULL;
    return 0;
}

static inline int phase_prepare(pairing_t *pr, int i)
{
    if (tpc_off_input_masks(pr->o[i], pr->A, pr->in[i]) != 0) {
        size_t a;
        for (a = 0U; a < pr->A; a++) {
            tpc_off_attempt_in_release(pr->p, &pr->in[i][a]);
        }
        tpc_party_retire(pr->P[i]);
        return -1;
    }
    return tpc_off_prepare(pr->o[i], pr->P[i], pr->A, pr->in[i],
                           pr->atts[i]);
}

/*
 * Pairing setup, key generation (values from the dealer, commitments and
 * their consistency check with the real protocol). Returns 0 on success.
 */
static inline int pairing_open_ex(pairing_t *pr, tpc_level_t lv,
                                  const tpc_off_opts_t *opts, uint8_t tag,
                                  size_t small_batch)
{
    uint8_t seed[32];
    uint8_t kseed[32];
    uint8_t sk[TPC_MAX_SK_BYTES];
    uint8_t rho[32];
    int rc[2];
    size_t i;
    memset(pr, 0, sizeof(*pr));
    pr->p = tpc_params_get(lv);
    pr->listen_fd = -1;
    if (opts != NULL) {
        pr->opts = *opts;
    }
    pr->test_small_batch = small_batch;
    for (i = 0U; i < 32U; i++) {
        seed[i] = (uint8_t)(i + (size_t)lv + tag);
        kseed[i] = (uint8_t)(5U * i + 3U + (size_t)lv + tag);
    }
    pr->P[0] = tpc_party_new(pr->p, 0U);
    pr->P[1] = tpc_party_new(pr->p, 1U);
    pr->d = tpc_dealer_new(pr->p, seed);
    if (pr->P[0] == NULL || pr->P[1] == NULL || pr->d == NULL ||
        tpc_net_loopback_pair(&pr->onl[0], &pr->onl[1]) != 0 ||
        tpc_net_tcp_listen("127.0.0.1", 0, &pr->listen_fd, &pr->port) !=
            0 ||
        run_phase(pr, phase_connect, rc) != 0 || rc[0] != 0 ||
        rc[1] != 0) {
        return -1;
    }
    if (run_phase(pr, phase_setup, rc) != 0 || rc[0] != 0 || rc[1] != 0) {
        return -1;
    }
    if (tpc_dealer_key_shares(pr->d, pr->P[0], pr->P[1], kseed, sk,
                              pr->sn[0], pr->sn[1]) != 0) {
        return -1;
    }
    tpc_fips_sk_decode(rho, pr->key.tr, pr->key.s1, pr->key.s2, pr->key.t0,
                       sk, pr->p);
    tpc_fips_expand_a(pr->key.a_ntt, rho, pr->p);
    memset(sk, 0, sizeof(sk));
    if (run_phase(pr, phase_key, rc) != 0 || rc[0] != 0 || rc[1] != 0) {
        return -1;
    }
    return 0;
}

static inline int pairing_open(pairing_t *pr, tpc_level_t lv,
                               const tpc_off_opts_t *opts, uint8_t tag)
{
    return pairing_open_ex(pr, lv, opts, tag, 0U);
}

/*
 * Pairing setup and distributed key generation using the real C_kg
 * circuit and commitments over Z_{2^n} and Z_q (no trusted dealer).
 */
static inline int pairing_open_real_ex(pairing_t *pr, tpc_level_t lv,
                                       const tpc_off_opts_t *opts,
                                       size_t small_batch)
{
    int rc[2];
    memset(pr, 0, sizeof(*pr));
    pr->p = tpc_params_get(lv);
    pr->listen_fd = -1;
    if (opts != NULL) {
        pr->opts = *opts;
    }
    pr->test_small_batch = small_batch;
    pr->P[0] = tpc_party_new(pr->p, 0U);
    pr->P[1] = tpc_party_new(pr->p, 1U);
    if (pr->P[0] == NULL || pr->P[1] == NULL ||
        tpc_net_loopback_pair(&pr->onl[0], &pr->onl[1]) != 0 ||
        tpc_net_tcp_listen("127.0.0.1", 0, &pr->listen_fd, &pr->port) !=
            0 ||
        run_phase(pr, phase_connect, rc) != 0 || rc[0] != 0 ||
        rc[1] != 0) {
        return -1;
    }
    if (run_phase(pr, phase_setup, rc) != 0 || rc[0] != 0 || rc[1] != 0) {
        return -1;
    }
    if (run_phase(pr, phase_keygen_real, rc) != 0 || rc[0] != 0 ||
        rc[1] != 0) {
        return -1;
    }
    return 0;
}

static inline int pairing_open_real(pairing_t *pr, tpc_level_t lv,
                                    const tpc_off_opts_t *opts)
{
    return pairing_open_real_ex(pr, lv, opts, 0U);
}

/*
 * Stand-in circuit outputs for A attempts (nonces[a] receives the nonce
 * of attempt a, if non-NULL). Returns 0 on success.
 */
static inline int pairing_inputs(pairing_t *pr, size_t A,
                                 int32_t (*nonces)[TPC_MAX_L * TPC_N])
{
    tpc_block128_t delta[2];
    size_t a;
    int b;
    tpc_off_delta(pr->o[0], &delta[0]);
    tpc_off_delta(pr->o[1], &delta[1]);
    for (b = 0; b < 2; b++) {
        pr->in[b] = (tpc_off_attempt_in_t *)calloc(
            A, sizeof(tpc_off_attempt_in_t));
        pr->atts[b] = (uint32_t *)calloc(A, sizeof(uint32_t));
        if (pr->in[b] == NULL || pr->atts[b] == NULL) {
            return -1;
        }
    }
    pr->A = A;
    for (a = 0U; a < A; a++) {
        tpc_off_attempt_in_t two[2];
        if (tpc_standin_attempt(pr->d, pr->p, delta, two,
                                nonces != NULL ? nonces[a] : NULL,
                                NULL) != 0) {
            return -1;
        }
        pr->in[0][a] = two[0];
        pr->in[1][a] = two[1];
    }
    return 0;
}

static inline void pairing_inputs_free(pairing_t *pr)
{
    int b;
    for (b = 0; b < 2; b++) {
        size_t a;
        if (pr->in[b] != NULL) {
            for (a = 0U; a < pr->A; a++) {
                tpc_off_attempt_in_release(pr->p, &pr->in[b][a]);
            }
        }
        free(pr->in[b]);
        free(pr->atts[b]);
        pr->in[b] = NULL;
        pr->atts[b] = NULL;
    }
}

/* Prepare A attempts; atts receives their indices. rc[i] as returned. */
static inline int pairing_prepare(pairing_t *pr, size_t A, uint32_t *atts,
                                  int32_t (*nonces)[TPC_MAX_L * TPC_N],
                                  int rc[2])
{
    if (pairing_inputs(pr, A, nonces) != 0) {
        pairing_inputs_free(pr);
        return -1;
    }
    if (run_phase(pr, phase_prepare, rc) != 0) {
        pairing_inputs_free(pr);
        return -1;
    }
    if (rc[0] == 0 && rc[1] == 0 && atts != NULL) {
        memcpy(atts, pr->atts[0], A * sizeof(uint32_t));
    }
    pairing_inputs_free(pr);
    return 0;
}

static inline void pairing_close(pairing_t *pr)
{
    int b;
    for (b = 0; b < 2; b++) {
        tpc_off_free(pr->o[b]);
        tpc_net_close(&pr->net[b]);
        tpc_net_close(&pr->onl[b]);
        tpc_party_free(pr->P[b]);
    }
    if (pr->listen_fd >= 0) {
        close(pr->listen_fd);
    }
    tpc_dealer_free(pr->d);
    memset(pr, 0, sizeof(*pr));
}

#endif /* TPC_TESTS_OFFLINE_PAIR_H */
