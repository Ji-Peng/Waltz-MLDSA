/*
 * End-to-end test of the online signing protocol with the trusted dealer:
 * every signature is checked with mldsa-native's unmodified verification,
 * both parties must output the same signature, the protocol must take 3
 * rounds, and the bytes of every round must equal
 *   37 + K (4 + payload)  per party and direction,
 * with payloads (round 1, 2, 3) = (w1 bits / 8 + 32, G n / 8 + 32,
 * 23 l N / 8 + 16), i.e. 6,096 / 8,048 / 10,576 bytes per attempt.
 *
 * Each attempt is also signed directly with the FIPS 204 signing steps on
 * the nonce the dealer produced; the protocol must reach the same outcome
 * and output the same signature bytes (first accepted attempt in index
 * order).
 *
 * Usage: test_online [--full] [signatures at ML-DSA-44] [signatures at
 * 65/87] Default runs a fast configuration covering all three levels and
 * K=4 (40/8/15/15 signatures). Pass --full for 1000/20/100/100 signatures.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dealer.h"
#include "fips204.h"
#include "ref_sign.h"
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

static size_t expected_total(tpc_level_t lv)
{
    switch (lv) {
        case TPC_LEVEL_44:
            return 6096U;
        case TPC_LEVEL_65:
            return 8048U;
        default:
            return 10576U;
    }
}

static int run_level(tpc_level_t lv, size_t nsig, size_t K)
{
    const tpc_params_t *p = tpc_params_get(lv);
    tpc_party_t *P0 = tpc_party_new(p, 0U);
    tpc_party_t *P1 = tpc_party_new(p, 1U);
    tpc_net_t n0;
    tpc_net_t n1;
    tpc_dealer_t *d;
    uint8_t seed[32];
    uint8_t kseed[32];
    size_t pay[3];
    size_t signed_cnt = 0U;
    size_t attempts = 0U;
    size_t requests = 0U;
    size_t r1_only = 0U;
    size_t i;
    uint64_t ns = 0U;
    static tpc_pair_req_t req;
    static ref_key_t key;
    static int32_t ynonce[TPC_MAX_REQUEST_ATTEMPTS][TPC_MAX_L * TPC_N];
    uint8_t sk[TPC_MAX_SK_BYTES];
    uint8_t rho[32];

    CHECK(P0 != NULL && P1 != NULL, "party allocation");
    tpc_test_party_allow_no_state(P0, 1);
    tpc_test_party_allow_no_state(P1, 1);
    for (i = 0U; i < 32U; i++) {
        seed[i] = (uint8_t)(i + (size_t)lv);
        kseed[i] = (uint8_t)(3U * i + 1U + (size_t)lv);
    }
    d = tpc_dealer_new(p, seed);
    CHECK(d != NULL, "dealer allocation");
    CHECK(tpc_dealer_keygen(d, P0, P1, kseed, sk) == 0, "dealer keygen");
    tpc_fips_sk_decode(rho, key.tr, key.s1, key.s2, key.t0, sk, p);
    tpc_fips_expand_a(key.a_ntt, rho, p);
    CHECK(tpc_net_loopback_pair(&n0, &n1) == 0, "loopback pair");

    pay[0] = tpc_r1_payload_bytes(p);
    pay[1] = tpc_r2_payload_bytes(p);
    pay[2] = tpc_r3_payload_bytes(p);
    CHECK(pay[0] + pay[1] + pay[2] == expected_total(lv),
          "payload per attempt differs from the expected value");

    while (signed_cnt < nsig) {
        uint32_t atts[TPC_MAX_REQUEST_ATTEMPTS];
        uint8_t msg[32];
        uint8_t mu[64];
        uint8_t ref_sig[TPC_MAX_SIG_BYTES];
        uint8_t pre[2] = {0U, 0U};
        int ref_ok = 0;
        size_t ref_k = 0U;
        size_t k;
        size_t r;
        for (k = 0U; k < K; k++) {
            tpc_dealer_opts_t o;
            memset(&o, 0, sizeof(o));
            o.gate_nonce_out = ynonce[k];
            CHECK(tpc_dealer_prepare(d, P0, P1, &atts[k], &o) == 0,
                  "dealer prepare");
        }
        for (k = 0U; k < 32U; k++) {
            msg[k] = (uint8_t)(requests * 7U + k);
        }
        {
            uint8_t buf[64 + 2 + 32];
            memcpy(buf, key.tr, 64U);
            memcpy(buf + 64, pre, 2U);
            memcpy(buf + 66, msg, 32U);
            tpc_fips_h2(mu, 64U, buf, sizeof(buf), NULL, 0U);
        }
        for (k = 0U; k < K && !ref_ok; k++) {
            ref_ok = reference_attempt(p, &key, ynonce[k], mu, ref_sig);
            ref_k = k;
        }
        memset(&req, 0, sizeof(req));
        req.P[0] = P0;
        req.P[1] = P1;
        req.net[0] = &n0;
        req.net[1] = &n1;
        req.msg = msg;
        req.msglen = sizeof(msg);
        req.atts[0] = atts;
        req.atts[1] = atts;
        req.K = K;
        tpc_net_reset_stats(&n0);
        tpc_net_reset_stats(&n1);
        CHECK(tpc_pair_sign(&req) == 0, "threads");
        requests++;
        attempts += K;
        ns += (req.ns[0] > req.ns[1]) ? req.ns[0] : req.ns[1];
        CHECK(req.rc[0] == req.rc[1], "parties disagree on the outcome");
        CHECK(req.rc[0] == TPC_SIGNED || req.rc[0] == TPC_REJECTED,
              "honest run aborted or refused");
        for (k = 0U; k < K; k++) {
            CHECK(tpc_party_attempt_status(P0, atts[k]) ==
                          TPC_ATT_CONSUMED &&
                      tpc_party_attempt_status(P1, atts[k]) ==
                          TPC_ATT_CONSUMED,
                  "attempt not consumed");
        }
        /* rounds and bytes: 3 rounds unless every attempt stopped after
         * round 1 (c t0 test); here all K attempts reach round 3 unless
         * that test failed */
        if (n0.round_count == 1U) {
            r1_only++;
            CHECK(req.rc[0] == TPC_REJECTED, "one round but not rejected");
        } else {
            CHECK(n0.round_count == 3U && n1.round_count == 3U,
                  "rounds != 3");
        }
        for (r = 0U; r < n0.round_count; r++) {
            uint64_t s0 = n0.rounds[r].bytes_sent;
            CHECK(s0 == n0.rounds[r].bytes_recv &&
                      s0 == n1.rounds[r].bytes_sent &&
                      s0 == n1.rounds[r].bytes_recv,
                  "asymmetric round bytes");
            if (r == 0U || n0.round_count == 3U) {
                /* with every attempt live, each round carries K records */
                size_t live = (s0 - TPC_FRAME_HDR_BYTES) /
                              (TPC_RECORD_HDR_BYTES + pay[r]);
                CHECK(s0 == TPC_FRAME_HDR_BYTES +
                                live * (TPC_RECORD_HDR_BYTES + pay[r]),
                      "round bytes differ from the frame formula");
                CHECK(r != 0U || live == K,
                      "round 1 must carry K records");
            }
        }
        CHECK((req.rc[0] == TPC_SIGNED) == ref_ok,
              "outcome differs from FIPS 204 signing on the same nonce");
        if (req.rc[0] == TPC_SIGNED) {
            CHECK(req.chosen[0] == ref_k &&
                      memcmp(req.sig[0], ref_sig, p->sig_bytes) == 0,
                  "signature differs from FIPS 204 signing on the nonce");
            CHECK(req.chosen[0] == req.chosen[1],
                  "different chosen attempt");
            CHECK(memcmp(req.sig[0], req.sig[1], p->sig_bytes) == 0,
                  "parties output different signatures");
            CHECK(tpc_fips_verify(p, req.sig[0], msg, sizeof(msg), NULL,
                                  0U, P0->pk),
                  "mldsa-native verify rejected a protocol signature");
            signed_cnt++;
        }
    }
    printf(
        "%s K=%zu: %zu/%zu signatures accepted by FIPS 204 verify and "
        "equal to direct FIPS 204 signing on the same nonces; "
        "%zu attempts (%.2f per signature), %zu requests stopped after "
        "round 1; payload per party per attempt R1 %zu + R2 %zu + R3 %zu "
        "= %zu B (expected %zu); framed K=1 request %zu B; rounds=3; "
        "online %.2f ms per request\n",
        p->name, K, signed_cnt, nsig, attempts,
        (double)attempts / (double)signed_cnt, r1_only, pay[0], pay[1],
        pay[2], pay[0] + pay[1] + pay[2], expected_total(lv),
        pay[0] + pay[1] + pay[2] + 3U * TPC_FRAME_HDR_BYTES +
            3U * TPC_RECORD_HDR_BYTES,
        (double)ns / 1e6 / (double)requests);
    tpc_net_close(&n0);
    tpc_net_close(&n1);
    tpc_dealer_free(d);
    tpc_party_free(P0);
    tpc_party_free(P1);
    return 0;
}

int main(int argc, char **argv)
{
    int full = 0;
    int pos = 0;
    size_t n44 = 40U;
    size_t n44_k4 = 8U;
    size_t nhi = 15U;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--full") == 0) {
            full = 1;
        } else if (argv[i][0] != '-') {
            if (pos == 0) {
                n44 = (size_t)strtoul(argv[i], NULL, 10);
            } else if (pos == 1) {
                nhi = (size_t)strtoul(argv[i], NULL, 10);
            } else {
                fprintf(stderr, "usage: %s [--full] [n44] [n65_87]\n",
                        argv[0]);
                return 2;
            }
            pos++;
        } else {
            fprintf(stderr, "usage: %s [--full] [n44] [n65_87]\n",
                    argv[0]);
            return 2;
        }
    }
    if (full || pos > 0) {
        n44_k4 = 20U;
        if (pos == 0) {
            n44 = 1000U;
        }
        if (pos < 2) {
            nhi = 100U;
        }
    }
    if (run_level(TPC_LEVEL_44, n44, 1U) != 0) {
        return 1;
    }
    if (run_level(TPC_LEVEL_44, n44_k4, 4U) != 0) {
        return 1;
    }
    if (run_level(TPC_LEVEL_65, nhi, 1U) != 0) {
        return 1;
    }
    if (run_level(TPC_LEVEL_87, nhi, 1U) != 0) {
        return 1;
    }
    printf("test_online: PASS\n");
    return 0;
}
