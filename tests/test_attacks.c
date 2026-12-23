/*
 * Tests with a deviating party.
 *
 *  (a) Out-of-range nonce share: the second party inputs R = q + 8190
 *      (a 23-bit value >= q) for its share of the nonce. With the range
 *      flags the preparation is fatal. With the flags skipped, the 23-bit
 *      modular subtraction is wrong whenever the nonce encoding is below
 *      8190: the effective nonce of the released response is shifted by
 *      8191 exactly at those coefficients, so it never falls in
 *      [-gamma1 + 1, -gamma1 + 8190] (a nonce hole that leaks s1 over many
 *      signatures), while every signature still verifies.
 *  (b) A tampered opening in round 2 (one masked gate input moved by
 *      2^(n-1), which would flip that gate's output) fails the MAC check:
 *      the honest party aborts. Tampered round 1 shares fail the digest.
 *  (c) A wrong round 3 tag makes the honest party output "rejected", never
 *      a signature, also for attempts the deviating party completes; a
 *      wrong encrypted share under the right tag makes it abort.
 *  (d) An attempt is consumed by its first request: a second request with
 *      it (any message) is refused before anything is sent; malformed
 *      requests are refused without consuming anything.
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dealer.h"
#include "fips204.h"
#include "runner.h"
#include "testing.h"
#include "tpc.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            return 1;                                                 \
        }                                                             \
    } while (0)

#define OFFSET_R 8190U

typedef struct {
    const tpc_params_t *p;
    tpc_party_t *P[2];
    tpc_net_t net[2];
    tpc_dealer_t *d;
    uint8_t sk[TPC_MAX_SK_BYTES];
} pairing_t;

static tpc_pair_req_t g_req;

static int pairing_open(pairing_t *x, tpc_level_t lv, uint8_t dseed)
{
    uint8_t seed[32];
    uint8_t kseed[32];
    size_t i;
    memset(x, 0, sizeof(*x));
    x->p = tpc_params_get(lv);
    for (i = 0U; i < 32U; i++) {
        seed[i] = (uint8_t)(dseed + i);
        /* same key in every pairing */
        kseed[i] = (uint8_t)(0xA5U ^ i);
    }
    x->P[0] = tpc_party_new(x->p, 0U);
    x->P[1] = tpc_party_new(x->p, 1U);
    x->d = tpc_dealer_new(x->p, seed);
    if (x->P[0] == NULL || x->P[1] == NULL || x->d == NULL) {
        return -1;
    }
    tpc_test_party_allow_no_state(x->P[0], 1);
    tpc_test_party_allow_no_state(x->P[1], 1);
    if (tpc_dealer_keygen(x->d, x->P[0], x->P[1], kseed, x->sk) != 0) {
        return -1;
    }
    return tpc_net_loopback_pair(&x->net[0], &x->net[1]);
}

static void pairing_close(pairing_t *x)
{
    tpc_net_close(&x->net[0]);
    tpc_net_close(&x->net[1]);
    tpc_dealer_free(x->d);
    tpc_party_free(x->P[0]);
    tpc_party_free(x->P[1]);
}

/* One request of both parties on the given attempts. */
static int request(pairing_t *x, const uint32_t *atts, size_t K,
                   const uint8_t *msg, size_t msglen)
{
    memset(&g_req, 0, sizeof(g_req));
    g_req.P[0] = x->P[0];
    g_req.P[1] = x->P[1];
    g_req.net[0] = &x->net[0];
    g_req.net[1] = &x->net[1];
    g_req.msg = msg;
    g_req.msglen = msglen;
    g_req.atts[0] = atts;
    g_req.atts[1] = atts;
    g_req.K = K;
    return tpc_pair_sign(&g_req);
}

/* ------------------------------------------------------------ (a) -- */

static void bad_nonce_input(void *ctx, uint32_t *R, size_t len)
{
    size_t i;
    (void)ctx;
    for (i = 0U; i < len; i++) {
        /* = 2^23 - 1 */
        R[i] = TPC_Q_U32 + OFFSET_R;
    }
}

/*
 * Run nsig signatures; for each, compare the effective nonce z - c s1 of
 * the signature with the nonce the gates tested. Counts coefficients
 * whose effective nonce lies in [-gamma1 + 1, -gamma1 + OFFSET_R] and
 * coefficients where the two nonces differ.
 */
static int nonce_run(pairing_t *x, size_t nsig,
                     const tpc_dealer_opts_t *base, size_t *hole,
                     size_t *diff, size_t *diff_expected)
{
    const tpc_params_t *p = x->p;
    size_t lN = p->l * TPC_N;
    int32_t *gate = (int32_t *)malloc(lN * sizeof(int32_t));
    int32_t *z = (int32_t *)malloc(lN * sizeof(int32_t));
    int32_t s1[TPC_MAX_L * TPC_N];
    int32_t s2[TPC_MAX_K * TPC_N];
    int32_t t0[TPC_MAX_K * TPC_N];
    uint8_t rho[32];
    uint8_t tr[64];
    size_t done = 0U;
    size_t req = 0U;
    tpc_dealer_opts_t o = *base;

    CHECK(gate != NULL && z != NULL, "allocation");
    tpc_fips_sk_decode(rho, tr, s1, s2, t0, x->sk, p);
    o.gate_nonce_out = gate;
    *hole = *diff = *diff_expected = 0U;
    while (done < nsig) {
        uint32_t att;
        uint8_t msg[8];
        tpc_chal_t c;
        int32_t cs1[TPC_N];
        size_t r;
        size_t m;
        CHECK(tpc_dealer_prepare(x->d, x->P[0], x->P[1], &att, &o) == 0,
              "preparation failed");
        memset(msg, (int)(req++ & 0xFFU), sizeof(msg));
        CHECK(request(x, &att, 1U, msg, sizeof(msg)) == 0, "threads");
        CHECK(g_req.rc[0] == g_req.rc[1] && (g_req.rc[0] == TPC_SIGNED ||
                                             g_req.rc[0] == TPC_REJECTED),
              "unexpected outcome");
        if (g_req.rc[0] != TPC_SIGNED) {
            continue;
        }
        CHECK(tpc_fips_verify(p, g_req.sig[0], msg, sizeof(msg), NULL, 0U,
                              x->P[0]->pk),
              "signature does not verify");
        tpc_fips_sig_decode_z(z, g_req.sig[0], p);
        tpc_fips_sample_in_ball(&c, p, g_req.sig[0]);
        for (r = 0U; r < p->l; r++) {
            tpc_chal_mul_i32(cs1, &c, s1 + r * TPC_N);
            for (m = 0U; m < TPC_N; m++) {
                size_t i = r * TPC_N + m;
                int32_t eff = z[i] - cs1[m];
                int32_t ubar = gate[i] + (p->gamma1 - 1);
                if (eff <= -p->gamma1 + (int32_t)OFFSET_R) {
                    (*hole)++;
                }
                if (eff != gate[i]) {
                    (*diff)++;
                    CHECK(eff == gate[i] + (int32_t)OFFSET_R + 1,
                          "shift is not 8191");
                }
                if (ubar < (int32_t)OFFSET_R) {
                    (*diff_expected)++;
                }
            }
        }
        done++;
    }
    free(gate);
    free(z);
    return 0;
}

static int test_range_flags(void)
{
    pairing_t x;
    tpc_dealer_opts_t o;
    uint32_t att = 0U;
    size_t hole;
    size_t diff;
    size_t dexp;
    const size_t nsig = 12U;

    /* With the range flags: fatal at preparation. */
    CHECK(pairing_open(&x, TPC_LEVEL_44, 1U) == 0, "pairing");
    memset(&o, 0, sizeof(o));
    o.p1_nonce_input = bad_nonce_input;
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, &o) != 0,
          "out-of-range nonce share was not caught by the range flags");
    CHECK(x.P[0]->dead && x.P[1]->dead, "pairing not retired");
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) != 0,
          "dead pairing prepared an attempt");
    printf(
        "(a) with the range flags: preparation fatal, pairing retired\n");
    pairing_close(&x);

    /* Honest reference run. */
    CHECK(pairing_open(&x, TPC_LEVEL_44, 2U) == 0, "pairing");
    memset(&o, 0, sizeof(o));
    CHECK(nonce_run(&x, nsig, &o, &hole, &diff, &dexp) == 0, "honest run");
    CHECK(diff == 0U,
          "honest effective nonce differs from the gate nonce");
    CHECK(hole > 0U, "honest run never used the low nonce range");
    printf(
        "(a) honest: %zu signatures, effective nonce = gate nonce at "
        "every coefficient, %zu coefficients in [-gamma1+1, "
        "-gamma1+%u]\n",
        nsig, hole, OFFSET_R);
    pairing_close(&x);

    /* Range flags skipped: the attack goes through. */
    CHECK(pairing_open(&x, TPC_LEVEL_44, 3U) == 0, "pairing");
    memset(&o, 0, sizeof(o));
    o.p1_nonce_input = bad_nonce_input;
    o.skip_range_flags = 1;
    CHECK(nonce_run(&x, nsig, &o, &hole, &diff, &dexp) == 0, "attack run");
    CHECK(diff > 0U && diff == dexp,
          "shift does not occur exactly where the nonce encoding < 8190");
    CHECK(hole == 0U, "no nonce hole under the attack");
    printf(
        "(a) flags skipped: %zu signatures all verify; effective nonce "
        "shifted by 8191 at %zu coefficients (exactly those with nonce "
        "encoding < %u); %zu coefficients in [-gamma1+1, -gamma1+%u] "
        "(nonce hole)\n",
        nsig, diff, OFFSET_R, hole, OFFSET_R);
    pairing_close(&x);
    return 0;
}

/* ------------------------------------------------------------ (b) -- */

typedef struct {
    unsigned int round;
    size_t offset;
    uint8_t xor_mask;
} tamper_t;

static void tamper_fn(void *ctx, unsigned int round, uint8_t *frame,
                      size_t len)
{
    const tamper_t *t = (const tamper_t *)ctx;
    if (round == t->round && t->offset < len) {
        frame[t->offset] ^= t->xor_mask;
    }
}

static int tamper_case(unsigned int round, size_t offset, uint8_t mask,
                       const char *what)
{
    pairing_t x;
    tamper_t t = {round, offset, mask};
    uint32_t att;
    uint32_t att2;
    uint8_t msg[4] = {1, 2, 3, 4};

    CHECK(pairing_open(&x, TPC_LEVEL_44, 10U) == 0, "pairing");
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
          "prepare");
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att2, NULL) == 0,
          "prepare");
    x.P[1]->tamper = tamper_fn;
    x.P[1]->tamper_ctx = &t;
    CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0, "threads");
    CHECK(g_req.rc[0] == TPC_ABORT, "honest party did not abort");
    CHECK(x.P[0]->dead, "honest party's pairing not retired");
    CHECK(tpc_party_attempt_status(x.P[0], att2) != TPC_ATT_PREPARED,
          "prepared material survived the abort");
    CHECK(tpc_sign(x.P[0], &x.net[0], msg, sizeof(msg), NULL, 0U, &att2,
                   1U, g_req.sig[0], NULL) == TPC_REFUSED,
          "dead pairing accepted a request");
    printf("(b) %s: honest party aborts, pairing retired\n", what);
    pairing_close(&x);
    return 0;
}

static int test_tampered_openings(void)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    size_t rec = TPC_FRAME_HDR_BYTES + TPC_RECORD_HDR_BYTES;
    size_t r2val = p->gates * p->n / 8U;
    /* gate 0 occupies bits 0..n-1 of the opened values; bit n-1 is bit 0
     * of byte 1 for n = 9: adds 2^(n-1), flipping pub of gate 0 */
    if (tamper_case(2U, rec + 1U, 0x01U,
                    "round 2 masked input moved by 2^(n-1)") != 0) {
        return 1;
    }
    if (tamper_case(2U, rec + 100U, 0x10U,
                    "round 2 masked input, one bit") != 0) {
        return 1;
    }
    if (tamper_case(2U, rec + r2val, 0x01U, "round 2 MAC hash") != 0) {
        return 1;
    }
    if (tamper_case(1U, rec + 5U, 0x04U, "round 1 share bit of w1") != 0) {
        return 1;
    }
    if (tamper_case(1U, 10U, 0x01U, "round 1 header (pid)") != 0) {
        return 1;
    }
    return 0;
}

/* ------------------------------------------------------------ (c) -- */

static int test_round3(void)
{
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    size_t padlen = 23U * p->l * TPC_N / 8U;
    size_t rec = TPC_FRAME_HDR_BYTES + TPC_RECORD_HDR_BYTES;
    pairing_t x;
    tamper_t t = {3U, rec + padlen, 0x80U};
    size_t i;
    size_t forced = 0U;
    size_t reqs = 0U;
    uint8_t msg[4] = {9, 9, 9, 9};

    /* wrong tag: honest outcome is always "rejected" */
    CHECK(pairing_open(&x, TPC_LEVEL_44, 20U) == 0, "pairing");
    x.P[1]->tamper = tamper_fn;
    x.P[1]->tamper_ctx = &t;
    for (i = 0U; i < 40U; i++) {
        uint32_t att;
        CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
              "prepare");
        CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0, "threads");
        reqs++;
        CHECK(g_req.rc[0] == TPC_REJECTED,
              "honest party output something other than rejected");
        if (g_req.rc[1] == TPC_SIGNED) {
            forced++;
        }
    }
    CHECK(forced > 0U, "no attempt would have been accepted");
    CHECK(!x.P[0]->dead, "a wrong tag must not end the pairing");
    printf(
        "(c) wrong round 3 tag: honest party rejected all %zu attempts, "
        "%zu of which the deviating party completed to a signature\n",
        reqs, forced);
    pairing_close(&x);

    /* wrong encrypted share under the right tag: honest party aborts */
    CHECK(pairing_open(&x, TPC_LEVEL_44, 21U) == 0, "pairing");
    t.offset = rec + 7U;
    t.xor_mask = 0x02U;
    x.P[1]->tamper = tamper_fn;
    x.P[1]->tamper_ctx = &t;
    for (i = 0U; i < 200U; i++) {
        uint32_t att;
        CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
              "prepare");
        CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0, "threads");
        CHECK(g_req.rc[0] != TPC_SIGNED,
              "honest party output a signature from a wrong share");
        if (g_req.rc[0] == TPC_ABORT) {
            break;
        }
    }
    CHECK(g_req.rc[0] == TPC_ABORT && x.P[0]->dead,
          "wrong share under the right tag was not fatal");
    printf(
        "(c) wrong encrypted share with the right tag: honest party "
        "aborts at the first attempt that passes the gates (request "
        "%zu)\n",
        i + 1U);
    pairing_close(&x);
    return 0;
}

/* ------------------------------------------------------------ (d) -- */

static int test_reuse(void)
{
    pairing_t x;
    uint32_t a;
    uint32_t b;
    uint32_t pairs[2];
    uint64_t sent;
    uint8_t m1[3] = {'o', 'n', 'e'};
    uint8_t m2[3] = {'t', 'w', 'o'};
    int i;

    CHECK(pairing_open(&x, TPC_LEVEL_44, 30U) == 0, "pairing");
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &a, NULL) == 0,
          "prepare");
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &b, NULL) == 0,
          "prepare");
    CHECK(request(&x, &a, 1U, m1, sizeof(m1)) == 0, "threads");
    CHECK(g_req.rc[0] == TPC_SIGNED || g_req.rc[0] == TPC_REJECTED,
          "first request failed");
    CHECK(tpc_party_attempt_status(x.P[0], a) == TPC_ATT_CONSUMED,
          "attempt not consumed");

    sent = x.net[0].total_bytes_sent + x.net[1].total_bytes_sent;
    for (i = 0; i < 2; i++) {
        const uint8_t *m = (i == 0) ? m2 : m1;
        CHECK(request(&x, &a, 1U, m, 3U) == 0, "threads");
        CHECK(g_req.rc[0] == TPC_REFUSED && g_req.rc[1] == TPC_REFUSED,
              "consumed attempt was used again");
    }
    pairs[0] = a;
    pairs[1] = b;
    CHECK(request(&x, pairs, 2U, m2, sizeof(m2)) == 0, "threads");
    CHECK(g_req.rc[0] == TPC_REFUSED && g_req.rc[1] == TPC_REFUSED,
          "request with a consumed attempt accepted");
    pairs[0] = b;
    pairs[1] = b;
    CHECK(request(&x, pairs, 2U, m2, sizeof(m2)) == 0, "threads");
    CHECK(g_req.rc[0] == TPC_REFUSED, "repeated index accepted");
    pairs[0] = b + 100U;
    CHECK(request(&x, pairs, 1U, m2, sizeof(m2)) == 0, "threads");
    CHECK(g_req.rc[0] == TPC_REFUSED, "unknown attempt accepted");
    CHECK(x.net[0].total_bytes_sent + x.net[1].total_bytes_sent == sent,
          "a refused request sent bytes");
    CHECK(tpc_party_attempt_status(x.P[0], b) == TPC_ATT_PREPARED,
          "a refused request consumed an attempt");
    CHECK(request(&x, &b, 1U, m2, sizeof(m2)) == 0, "threads");
    CHECK(g_req.rc[0] == TPC_SIGNED || g_req.rc[0] == TPC_REJECTED,
          "fresh attempt after refusals failed");
    printf(
        "(d) second request with a consumed attempt refused (both "
        "messages), nothing sent; malformed requests refused without "
        "consuming\n");

    /* consumed even when the peer never answers */
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &a, NULL) == 0,
          "prepare");
    tpc_net_close(&x.net[1]);
    CHECK(tpc_sign(x.P[0], &x.net[0], m1, sizeof(m1), NULL, 0U, &a, 1U,
                   g_req.sig[0], NULL) == TPC_ABORT,
          "missing peer message not fatal");
    CHECK(tpc_party_attempt_status(x.P[0], a) == TPC_ATT_CONSUMED,
          "attempt not consumed after a failed request");
    CHECK(x.P[0]->dead, "pairing not retired after a missing message");
    printf(
        "(d) attempt consumed and pairing retired when the peer does not "
        "answer\n");
    pairing_close(&x);
    return 0;
}

/* ------------------------------------------------------------ (e) -- */

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int blocked_r2;
    int release;
} stall_r2_ctx_t;

static void stall_after_r1_tamper(void *ctx, unsigned int round,
                                  uint8_t *frame, size_t len)
{
    stall_r2_ctx_t *st = (stall_r2_ctx_t *)ctx;
    (void)frame;
    (void)len;
    if (round == 2U) {
        pthread_mutex_lock(&st->mu);
        st->blocked_r2 = 1;
        while (!st->release) {
            pthread_cond_wait(&st->cv, &st->mu);
        }
        pthread_mutex_unlock(&st->mu);
    }
}

typedef struct {
    tpc_party_t *P;
    tpc_net_t *net;
    const uint8_t *msg;
    size_t msglen;
    const uint32_t *atts;
    size_t K;
    uint8_t sig[TPC_MAX_SIG_BYTES];
    int rc;
} peer_sign_arg_t;

static void *peer_sign_thread(void *arg)
{
    peer_sign_arg_t *a = (peer_sign_arg_t *)arg;
    a->rc = tpc_sign(a->P, a->net, a->msg, a->msglen, NULL, 0U, a->atts,
                     a->K, a->sig, NULL);
    return NULL;
}

static int test_recv_timeout_retire(void)
{
    pairing_t x;
    char tmpl[] = "/tmp/tpc_timeout_XXXXXX";
    char *dir = NULL;
    char state_path[512];
    uint32_t atts[4];
    uint32_t extra_att = 0U;
    uint8_t msg[8] = {0x42, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
    uint8_t sig[TPC_MAX_SIG_BYTES];
    stall_r2_ctx_t st;
    peer_sign_arg_t p1_arg;
    pthread_t th;
    uint64_t t0;
    uint64_t dt_ms;
    uint64_t sent_after;
    tpc_party_t *reopen = NULL;
    int rc0;
    size_t k;

    dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "mkdtemp");
    snprintf(state_path, sizeof(state_path), "%s/p0.state", dir);

    CHECK(pairing_open(&x, TPC_LEVEL_44, 40U) == 0, "pairing");
    CHECK(tpc_party_set_state_file(x.P[0], state_path) == 0,
          "attach durable state file");
    for (k = 0U; k < 4U; k++) {
        CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &atts[k], NULL) == 0,
              "prepare request attempt");
    }
    CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &extra_att, NULL) == 0,
          "prepare unconsumed attempt");

    /* Short receive timeout on honest P0; silent P1 stalls before round 2.
     */
    CHECK(tpc_net_set_recv_timeout(&x.net[0], 150U) == 0,
          "set recv timeout");
    CHECK(tpc_net_set_recv_timeout(&x.net[1], 2000U) == 0,
          "set peer recv timeout");

    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.mu, NULL);
    pthread_cond_init(&st.cv, NULL);
    x.P[1]->tamper = stall_after_r1_tamper;
    x.P[1]->tamper_ctx = &st;

    memset(&p1_arg, 0, sizeof(p1_arg));
    p1_arg.P = x.P[1];
    p1_arg.net = &x.net[1];
    p1_arg.msg = msg;
    p1_arg.msglen = sizeof(msg);
    p1_arg.atts = atts;
    p1_arg.K = 4U;

    CHECK(pthread_create(&th, NULL, peer_sign_thread, &p1_arg) == 0,
          "spawn peer thread");
    t0 = tpc_net_now_ns();
    rc0 = tpc_sign(x.P[0], &x.net[0], msg, sizeof(msg), NULL, 0U, atts, 4U,
                   sig, NULL);
    dt_ms = (tpc_net_now_ns() - t0) / 1000000ULL;

    pthread_mutex_lock(&st.mu);
    CHECK(st.blocked_r2 == 1, "peer never reached round 2");
    st.release = 1;
    pthread_cond_broadcast(&st.cv);
    pthread_mutex_unlock(&st.mu);

    CHECK(rc0 == TPC_ABORT, "honest party did not abort on silent peer");
    CHECK(dt_ms >= 100ULL && dt_ms < 2000ULL,
          "timeout abort duration out of bounds");
    CHECK(x.P[0]->dead == 1 && x.P[0]->has_key == 0,
          "honest party not retired on timeout");
    CHECK(tpc_party_attempt(x.P[0], extra_att) == NULL &&
              tpc_party_attempt_status(x.P[0], extra_att) !=
                  TPC_ATT_PREPARED,
          "unconsumed attempt secrets survived timeout retirement");

    /* Further signing must be refused without sending bytes. */
    sent_after = x.net[0].total_bytes_sent;
    CHECK(tpc_sign(x.P[0], &x.net[0], msg, sizeof(msg), NULL, 0U,
                   &extra_att, 1U, sig, NULL) == TPC_REFUSED,
          "retired party accepted further signing");
    CHECK(x.net[0].total_bytes_sent == sent_after,
          "retired party sent bytes on refused signing");

    /* Close transport so P1 finishes cleanly, then join. */
    tpc_net_close(&x.net[0]);
    CHECK(pthread_join(th, NULL) == 0, "join peer thread");
    pthread_cond_destroy(&st.cv);
    pthread_mutex_destroy(&st.mu);
    pairing_close(&x);

    /* Durable state log must replay the retirement record. */
    reopen = tpc_party_new(tpc_params_get(TPC_LEVEL_44), 0U);
    CHECK(reopen != NULL, "alloc reopen party");
    CHECK(tpc_party_set_state_file(reopen, state_path) == 0,
          "replay state file after timeout");
    CHECK(reopen->dead == 1 && reopen->has_key == 0,
          "timeout retirement not persisted in durable state file");
    tpc_party_free(reopen);

    (void)unlink(state_path);
    (void)rmdir(dir);
    printf(
        "(e) peer silent after round 1: honest party aborts in %llu ms, "
        "retires durably, erases unconsumed attempts, refuses further "
        "signing\n",
        (unsigned long long)dt_ms);
    return 0;
}

/* ------------------------------------------------------------ (f) -- */

static uint64_t find_reject_threshold(const tpc_params_t *p, uint64_t n)
{
    uint64_t r;
    for (r = 0ULL; r <= n; r++) {
        if (tpc_test_reject_rate_exceeded(p, n, r)) {
            return r;
        }
    }
    return n + 1ULL;
}

static int test_reject_rate_monitor(void)
{
    static const tpc_level_t levels[3] = {TPC_LEVEL_44, TPC_LEVEL_65,
                                          TPC_LEVEL_87};
    static const uint64_t expected_n_first[3] = {350ULL, 425ULL, 310ULL};
    uint64_t thresh1k[3];
    size_t li;

    /*
     * Verify N_min = 256, exact first full-suppression retirement N_first
     * (350 / 425 / 310 for ML-DSA-44 / 65 / 87), and interior thresholds
     * at N = 1000.
     */
    for (li = 0U; li < 3U; li++) {
        const tpc_params_t *p = tpc_params_get(levels[li]);
        uint64_t n_first = 0ULL;
        uint64_t n;

        CHECK(!tpc_test_reject_rate_exceeded(p, 255ULL, 255ULL),
              "monitor must not fire below N_min = 256");
        CHECK(!tpc_test_reject_rate_exceeded(p, 256ULL, 256ULL),
              "monitor must not fire at N=256 under 2^-131 KL rule");
        for (n = 256ULL; n <= 500ULL; n++) {
            if (tpc_test_reject_rate_exceeded(p, n, n)) {
                n_first = n;
                break;
            }
        }
        CHECK(n_first == expected_n_first[li],
              "first full-suppression retirement N mismatch");
        CHECK(!tpc_test_reject_rate_exceeded(p, n_first - 1ULL,
                                             n_first - 1ULL),
              "full suppression fired before N_first");
        CHECK(!tpc_test_reject_rate_exceeded(p, n_first, n_first - 1ULL),
              "R = N_first - 1 must not exceed bound at N_first");
        CHECK(tpc_test_reject_rate_exceeded(p, n_first, n_first),
              "R = N_first must exceed bound at N_first");

        thresh1k[li] = find_reject_threshold(p, 1000ULL);
        CHECK(thresh1k[li] > 800ULL && thresh1k[li] < 1000ULL,
              "threshold at N=1000 out of expected range");
        CHECK(!tpc_test_reject_rate_exceeded(p, 1000ULL,
                                             thresh1k[li] - 1ULL),
              "threshold - 1 at N=1000 must not exceed bound");
        CHECK(tpc_test_reject_rate_exceeded(p, 1000ULL, thresh1k[li]),
              "threshold at N=1000 must exceed bound");
    }
    /*
     * Post-Round-2 rejection thresholds satisfy
     * 0.7460 (ML-DSA-87) < 0.7712 (ML-DSA-44) < 0.8073 (ML-DSA-65), so
     * both N_first and threshold(N=1000) follow 87 < 44 < 65.
     */
    CHECK(thresh1k[2] < thresh1k[0] && thresh1k[0] < thresh1k[1],
          "reject thresholds not ordered by level acceptance rate");

    /*
     * Honest monitored rejection rates must never false-alarm even at
     * large N: check both exact theoretical rate + 2^-14 and the measured
     * 99.99% Wilson upper bounds over 10,000,000 attempts per level.
     */
    CHECK(!tpc_test_reject_rate_exceeded(tpc_params_get(TPC_LEVEL_44),
                                         10000000ULL, 7673648ULL),
          "ML-DSA-44 monitor false-alarmed at theoretical p_cert rate");
    CHECK(!tpc_test_reject_rate_exceeded(tpc_params_get(TPC_LEVEL_65),
                                         10000000ULL, 8047057ULL),
          "ML-DSA-65 monitor false-alarmed at theoretical p_cert rate");
    CHECK(!tpc_test_reject_rate_exceeded(tpc_params_get(TPC_LEVEL_87),
                                         10000000ULL, 7420365ULL),
          "ML-DSA-87 monitor false-alarmed at theoretical p_cert rate");
    CHECK(!tpc_test_reject_rate_exceeded(tpc_params_get(TPC_LEVEL_44),
                                         10000000ULL, 7677490ULL),
          "ML-DSA-44 monitor false-alarmed at 99.99% CI upper rate");
    CHECK(!tpc_test_reject_rate_exceeded(tpc_params_get(TPC_LEVEL_65),
                                         10000000ULL, 8051260ULL),
          "ML-DSA-65 monitor false-alarmed at 99.99% CI upper rate");
    CHECK(!tpc_test_reject_rate_exceeded(tpc_params_get(TPC_LEVEL_87),
                                         10000000ULL, 7425870ULL),
          "ML-DSA-87 monitor false-alarmed at 99.99% CI upper rate");

    /*
     * Drive each level through real tpc_sign with a forced-reject R3 tag:
     * (1) 255/255 (below N_min): stays alive;
     * (2) (N_first - 1)/(N_first - 1) (full suppression below N_first):
     *     stays alive;
     * (3) 1000 / (thresh1k - 1) (interior below bound): stays alive;
     * (4) N_first / N_first (full suppression hits N_first): retires
     *     pairing and refuses further signing, persisting retirement to
     *     durable state.
     */
    for (li = 0U; li < 3U; li++) {
        const tpc_params_t *p = tpc_params_get(levels[li]);
        uint64_t n_first = expected_n_first[li];
        size_t padlen = 23U * p->l * TPC_N / 8U;
        size_t rec = TPC_FRAME_HDR_BYTES + TPC_RECORD_HDR_BYTES;
        tamper_t bad_tag = {3U, rec + padlen, 0x80U};
        char tmpl[] = "/tmp/tpc_rejmon_XXXXXX";
        char *dir = mkdtemp(tmpl);
        char state_path[512];
        pairing_t x;
        uint32_t att;
        uint32_t extra_att;
        uint8_t msg[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
        tpc_party_t *reopen = NULL;
        uint64_t sent_after;

        CHECK(dir != NULL, "mkdtemp for reject monitor");
        snprintf(state_path, sizeof(state_path), "%s/p0.state", dir);

        CHECK(pairing_open(&x, levels[li], (uint8_t)(50U + li)) == 0,
              "pairing for reject monitor");
        CHECK(tpc_party_set_state_file(x.P[0], state_path) == 0,
              "attach durable state for reject monitor");
        x.P[1]->tamper = tamper_fn;
        x.P[1]->tamper_ctx = &bad_tag;

        /* Case 1: 254/254 -> +1 reject -> 255/255 (< N_min = 256). */
        tpc_test_party_set_reject_counters(x.P[0], 254ULL, 254ULL);
        CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
              "prepare below N_min");
        CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0,
              "sign < N_min");
        CHECK(g_req.rc[0] == TPC_REJECTED && !x.P[0]->dead,
              "pairing retired below N_min = 256");

        /* Case 2: (N_first - 2)/(N_first - 2) -> (N_first - 1)/(N_first -
         * 1). */
        tpc_test_party_set_reject_counters(x.P[0], n_first - 2ULL,
                                           n_first - 2ULL);
        CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
              "prepare below N_first");
        CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0,
              "sign below N_first");
        CHECK(g_req.rc[0] == TPC_REJECTED && !x.P[0]->dead,
              "pairing retired before N_first under full suppression");

        /* Case 3: 999/(thresh1k - 2) -> 1000/(thresh1k - 1). */
        tpc_test_party_set_reject_counters(x.P[0], 999ULL,
                                           thresh1k[li] - 2ULL);
        CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
              "prepare below interior threshold");
        CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0,
              "sign below interior threshold");
        CHECK(g_req.rc[0] == TPC_REJECTED && !x.P[0]->dead,
              "pairing retired at interior thresh - 1");

        /* Case 4: (N_first - 1)/(N_first - 1) -> N_first/N_first. */
        tpc_test_party_set_reject_counters(x.P[0], n_first - 1ULL,
                                           n_first - 1ULL);
        CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
              "prepare at N_first");
        CHECK(
            tpc_dealer_prepare(x.d, x.P[0], x.P[1], &extra_att, NULL) == 0,
            "prepare extra attempt");
        CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0,
              "sign at N_first");
        CHECK(g_req.rc[0] == TPC_ABORT && x.P[0]->dead && !x.P[0]->has_key,
              "pairing did not retire when exceeding reject threshold");
        CHECK(tpc_party_attempt(x.P[0], extra_att) == NULL,
              "unconsumed attempt survived reject-rate retirement");

        sent_after = x.net[0].total_bytes_sent;
        CHECK(tpc_sign(x.P[0], &x.net[0], msg, sizeof(msg), NULL, 0U,
                       &extra_att, 1U, g_req.sig[0], NULL) == TPC_REFUSED,
              "retired party accepted sign after reject-rate abort");
        CHECK(x.net[0].total_bytes_sent == sent_after,
              "retired party sent bytes after reject-rate abort");

        pairing_close(&x);

        reopen = tpc_party_new(p, 0U);
        CHECK(reopen != NULL, "alloc reopen party");
        CHECK(tpc_party_set_state_file(reopen, state_path) == 0,
              "replay state file after reject-rate retirement");
        CHECK(reopen->dead == 1 && reopen->has_key == 0,
              "reject-rate retirement not persisted in durable state");
        tpc_party_free(reopen);

        (void)unlink(state_path);
        (void)rmdir(dir);
    }

    printf(
        "(f) reject-rate monitor (N_min=256, 2^-131 Chernoff-Hoeffding): "
        "first full-suppression retirement at N=350/425/310 "
        "(ML-DSA-44/65/87), N=1000 thresholds=%llu/%llu/%llu; below stays "
        "alive, above retires durably\n",
        (unsigned long long)thresh1k[0], (unsigned long long)thresh1k[1],
        (unsigned long long)thresh1k[2]);
    return 0;
}

/* ------------------------------------------------------------ (g) -- */

static int test_hint_weight_rejections(void)
{
    static const tpc_level_t levels[3] = {TPC_LEVEL_44, TPC_LEVEL_65,
                                          TPC_LEVEL_87};
    static const char *const level_names[3] = {"ML-DSA-44", "ML-DSA-65",
                                               "ML-DSA-87"};
    uint8_t msg[8] = {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38};
    size_t li;

    /*
     * (g1) Honest forced hint-weight rejection across all levels: with
     * force_hint_reject set on both parties, an attempt whose Round-3 tag
     * matches must return TPC_REJECTED without retiring either party,
     * incrementing passed_r2 and hint_rejected by 1 while leaving
     * rejected_after_r2 unchanged.
     */
    for (li = 0U; li < 3U; li++) {
        pairing_t x;
        size_t i;
        int hit = 0;

        CHECK(pairing_open(&x, levels[li], (uint8_t)(60U + li)) == 0,
              "pairing for forced hint reject");
        tpc_test_party_force_hint_reject(x.P[0], 1);
        tpc_test_party_force_hint_reject(x.P[1], 1);

        for (i = 0U; i < 200U; i++) {
            uint32_t att;
            uint64_t p0 = x.P[0]->passed_r2;
            uint64_t r0 = x.P[0]->rejected_after_r2;
            uint64_t h0 = x.P[0]->hint_rejected;
            uint64_t p1 = x.P[1]->passed_r2;
            uint64_t r1 = x.P[1]->rejected_after_r2;
            uint64_t h1 = x.P[1]->hint_rejected;

            CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
                  "prepare for forced hint reject");
            CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0,
                  "threads for forced hint reject");
            CHECK(
                g_req.rc[0] == TPC_REJECTED && g_req.rc[1] == TPC_REJECTED,
                "forced hint reject did not return TPC_REJECTED");
            CHECK(!x.P[0]->dead && !x.P[1]->dead,
                  "forced hint reject retired a party");
            if (x.P[0]->hint_rejected > h0) {
                CHECK(x.P[0]->passed_r2 == p0 + 1ULL &&
                          x.P[1]->passed_r2 == p1 + 1ULL,
                      "forced hint reject did not increment passed_r2");
                CHECK(x.P[0]->rejected_after_r2 == r0 &&
                          x.P[1]->rejected_after_r2 == r1,
                      "forced hint reject incremented rejected_after_r2");
                CHECK(x.P[0]->hint_rejected == h0 + 1ULL &&
                          x.P[1]->hint_rejected == h1 + 1ULL,
                      "forced hint reject did not increment "
                      "hint_rejected");
                hit = 1;
                break;
            }
            CHECK(x.P[0]->passed_r2 == x.P[1]->passed_r2 &&
                      x.P[0]->rejected_after_r2 ==
                          x.P[1]->rejected_after_r2 &&
                      x.P[0]->hint_rejected == x.P[1]->hint_rejected,
                  "party counters diverged before forced hint reject");
        }
        CHECK(hit, "forced hint-weight rejection never reached");
        pairing_close(&x);
    }
    printf(
        "(g1) honest forced hint rejection (%s/%s/%s): TPC_REJECTED, "
        "neither party dead, passed_r2 +1, rejected_after_r2 +0, "
        "hint_rejected +1 on both\n",
        level_names[0], level_names[1], level_names[2]);

    /*
     * (g2) Altered z share under forced hint rejection: force_hint_reject
     * is set on P0 only, and P1's Round-3 frame flips bit 0 of the first
     * encrypted z-share field (strictly inside the padded z region, not
     * the tag). The decrypted z stays in range but HighBits(A z - c t) no
     * longer re-hashes to c~, so P0 must abort and retire without
     * incrementing hint_rejected.
     */
    for (li = 0U; li < 3U; li++) {
        const tpc_params_t *p = tpc_params_get(levels[li]);
        size_t padlen = 23U * p->l * TPC_N / 8U;
        size_t rec = TPC_FRAME_HDR_BYTES + TPC_RECORD_HDR_BYTES;
        size_t z_off = rec;
        tamper_t bad_z;
        pairing_t x;
        size_t i;
        int aborted = 0;

        CHECK(z_off >= rec && z_off < rec + padlen,
              "z-share tamper offset outside encrypted z region");
        bad_z.round = 3U;
        bad_z.offset = z_off;
        bad_z.xor_mask = 0x01U;

        CHECK(pairing_open(&x, levels[li], (uint8_t)(70U + li)) == 0,
              "pairing for altered z share");
        tpc_test_party_force_hint_reject(x.P[0], 1);
        x.P[1]->tamper = tamper_fn;
        x.P[1]->tamper_ctx = &bad_z;

        for (i = 0U; i < 200U; i++) {
            uint32_t att;
            CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &att, NULL) == 0,
                  "prepare for altered z share");
            CHECK(request(&x, &att, 1U, msg, sizeof(msg)) == 0,
                  "threads for altered z share");
            CHECK(g_req.rc[0] != TPC_SIGNED,
                  "P0 signed with forced hint rejection");
            CHECK(x.P[0]->hint_rejected == 0ULL,
                  "altered z share incremented hint_rejected");
            if (g_req.rc[0] == TPC_ABORT) {
                CHECK(g_req.rc[1] == TPC_SIGNED ||
                          x.P[1]->hint_rejected > 0ULL,
                      "peer did not pass Round-2 norm checks on abort");
                if (g_req.rc[1] == TPC_SIGNED) {
                    int32_t z_dec[TPC_MAX_L * TPC_N];
                    int32_t bound = p->gamma1 - p->beta - 1;
                    tpc_fips_sig_decode_z(z_dec, g_req.sig[1], p);
                    CHECK(z_dec[0] > -bound && z_dec[0] < bound,
                          "flipped z coefficient landed on norm boundary");
                }
                aborted = 1;
                break;
            }
        }
        CHECK(aborted && g_req.rc[0] == TPC_ABORT && x.P[0]->dead,
              "altered z share under forced hint rejection did not abort");
        CHECK(x.P[0]->hint_rejected == 0ULL,
              "aborted altered z share incremented hint_rejected");
        pairing_close(&x);
    }
    printf(
        "(g2) altered z share under forced hint rejection (%s/%s/%s): "
        "P0 returns TPC_ABORT and retires, hint_rejected stays 0\n",
        level_names[0], level_names[1], level_names[2]);

    /*
     * (g3) Natural path at ML-DSA-44 without forcing (K = 4 per request,
     * capped at 4000 attempts): verify no abort occurs and check per-batch
     * and cumulative counter conservation on both parties.
     */
    {
        const size_t batch_k = 4U;
        const size_t max_attempts = 4000U;
        pairing_t x;
        size_t total_atts = 0U;
        uint64_t signed_reqs = 0ULL;
        uint64_t signed_atts[2] = {0ULL, 0ULL};
        uint32_t req_idx = 0U;

        CHECK(pairing_open(&x, TPC_LEVEL_44, 80U) == 0,
              "pairing for natural hint path");
        while (total_atts < max_attempts &&
               x.P[0]->hint_rejected == 0ULL) {
            uint32_t atts[4];
            uint8_t rmsg[8];
            uint64_t prev_p[2];
            uint64_t prev_r[2];
            uint64_t prev_h[2];
            size_t k;
            size_t pi;

            for (k = 0U; k < batch_k; k++) {
                CHECK(tpc_dealer_prepare(x.d, x.P[0], x.P[1], &atts[k],
                                         NULL) == 0,
                      "prepare for natural hint path");
            }
            for (k = 0U; k < sizeof(rmsg); k++) {
                rmsg[k] = (uint8_t)((req_idx >> ((k & 3U) * 8U)) ^ k);
            }
            req_idx++;

            for (pi = 0U; pi < 2U; pi++) {
                prev_p[pi] = x.P[pi]->passed_r2;
                prev_r[pi] = x.P[pi]->rejected_after_r2;
                prev_h[pi] = x.P[pi]->hint_rejected;
            }
            CHECK(request(&x, atts, batch_k, rmsg, sizeof(rmsg)) == 0,
                  "threads for natural hint path");
            CHECK(g_req.rc[0] != TPC_ABORT && g_req.rc[1] != TPC_ABORT,
                  "unexpected TPC_ABORT in natural hint path");
            CHECK(g_req.rc[0] == g_req.rc[1] &&
                      (g_req.rc[0] == TPC_SIGNED ||
                       g_req.rc[0] == TPC_REJECTED),
                  "unexpected outcome in natural hint path");
            CHECK(!x.P[0]->dead && !x.P[1]->dead,
                  "party retired in natural hint path");
            if (g_req.rc[0] == TPC_SIGNED) {
                CHECK(g_req.chosen[0] == g_req.chosen[1] &&
                          g_req.chosen[0] < batch_k,
                      "chosen attempt mismatch in natural hint path");
                signed_reqs++;
            }
            for (pi = 0U; pi < 2U; pi++) {
                uint64_t dp = x.P[pi]->passed_r2 - prev_p[pi];
                uint64_t dr = x.P[pi]->rejected_after_r2 - prev_r[pi];
                uint64_t dh = x.P[pi]->hint_rejected - prev_h[pi];
                uint64_t ds;

                CHECK(dp <= (uint64_t)batch_k,
                      "passed_r2 delta exceeds batch size");
                CHECK(dr + dh <= dp,
                      "rejected_after_r2 + hint_rejected exceeds "
                      "passed_r2");
                ds = dp - dr - dh;
                if (g_req.rc[pi] == TPC_REJECTED) {
                    CHECK(ds == 0ULL,
                          "rejected request had signed attempts");
                } else {
                    CHECK(ds >= 1ULL &&
                              ds <= (uint64_t)(batch_k - g_req.chosen[pi]),
                          "signed attempt count inconsistent with chosen");
                }
                signed_atts[pi] += ds;
            }
            CHECK(x.P[0]->passed_r2 == x.P[1]->passed_r2 &&
                      x.P[0]->rejected_after_r2 ==
                          x.P[1]->rejected_after_r2 &&
                      x.P[0]->hint_rejected == x.P[1]->hint_rejected,
                  "party counters diverged in natural hint path");
            total_atts += batch_k;
        }
        for (li = 0U; li < 2U; li++) {
            CHECK(x.P[li]->passed_r2 == signed_atts[li] +
                                            x.P[li]->rejected_after_r2 +
                                            x.P[li]->hint_rejected,
                  "cumulative counter conservation failed");
            CHECK(signed_atts[li] >= signed_reqs,
                  "signed attempts below signed requests");
        }
        if (x.P[0]->hint_rejected >= 1ULL) {
            printf(
                "(g3) natural path (ML-DSA-44, K=%zu): observed "
                "hint_rejected=%llu after %zu attempts "
                "(passed_r2=%llu, signed_atts=%llu, "
                "rejected_after_r2=%llu, no abort)\n",
                batch_k, (unsigned long long)x.P[0]->hint_rejected,
                total_atts, (unsigned long long)x.P[0]->passed_r2,
                (unsigned long long)signed_atts[0],
                (unsigned long long)x.P[0]->rejected_after_r2);
        } else {
            printf(
                "(g3) natural path (ML-DSA-44, K=%zu): reached cap of "
                "%zu attempts with hint_rejected=0 "
                "(passed_r2=%llu, signed_atts=%llu, "
                "rejected_after_r2=%llu, no abort)\n",
                batch_k, max_attempts,
                (unsigned long long)x.P[0]->passed_r2,
                (unsigned long long)signed_atts[0],
                (unsigned long long)x.P[0]->rejected_after_r2);
        }
        pairing_close(&x);
    }

    return 0;
}

int main(void)
{
    if (test_range_flags() != 0 || test_tampered_openings() != 0 ||
        test_round3() != 0 || test_reuse() != 0 ||
        test_recv_timeout_retire() != 0 ||
        test_reject_rate_monitor() != 0 ||
        test_hint_weight_rejections() != 0) {
        return 1;
    }
    printf("test_attacks: PASS\n");
    return 0;
}
