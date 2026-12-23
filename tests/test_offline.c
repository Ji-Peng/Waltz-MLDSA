/*
 * End-to-end test of the two-party preprocessing: the table strings of
 * every gate and the commitments to the mask and key shares come from the
 * real two-party protocol (row triples, keyed check, equality test,
 * permutation, code combination; Galois-ring commitments with their
 * consistency check); the nonce, w1 and the gate inputs alpha and K come
 * from the circuit stand-in. Every attempt is then signed online and the
 * outcome must equal direct FIPS 204 signing on the same nonce: the same
 * signature bytes when the attempt is accepted, "rejected" otherwise.
 * Signatures are also checked with mldsa-native's verification.
 *
 * Usage: test_offline [--full] [level 44|65|87] [signatures] [attempts]
 *   Default runs a fast configuration (ML-DSA-44, 2 signatures, A = 3,
 *   s = 64, test-only small triple batch). Pass --full for 50 signatures.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "offline_pair.h"
#include "runner.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            return 1;                                                 \
        }                                                             \
    } while (0)

static int run(tpc_level_t lv, size_t nsig, size_t A, size_t small_batch)
{
    static pairing_t pr;
    static tpc_pair_req_t req;
    static int32_t nonce[16][TPC_MAX_L * TPC_N];
    tpc_off_opts_t opts;
    size_t signed_cnt = 0U;
    size_t attempts = 0U;
    size_t groups = 0U;
    uint64_t prep_ns = 0U;
    int rc[2];

    memset(&opts, 0, sizeof(opts));
    opts.sec = 64U;
    CHECK(A >= 1U && A <= 16U, "attempts per group");
    CHECK(pairing_open_ex(&pr, lv, &opts, 1U, small_batch) == 0,
          "pairing setup and key");
    tpc_test_party_allow_no_state(pr.P[0], 1);
    tpc_test_party_allow_no_state(pr.P[1], 1);
    while (signed_cnt < nsig) {
        uint32_t atts[16];
        size_t k;
        CHECK(pairing_prepare(&pr, A, atts, nonce, rc) == 0, "prepare");
        CHECK(rc[0] == 0 && rc[1] == 0, "honest preparation aborted");
        prep_ns += pr.ns[0] > pr.ns[1] ? pr.ns[0] : pr.ns[1];
        groups++;
        for (k = 0U; k < A && signed_cnt < nsig; k++) {
            uint8_t msg[32];
            uint8_t mu[64];
            uint8_t ref_sig[TPC_MAX_SIG_BYTES];
            uint8_t pre[2] = {0U, 0U};
            int ref_ok;
            size_t i;
            for (i = 0U; i < 32U; i++) {
                msg[i] = (uint8_t)(attempts * 13U + i);
            }
            {
                uint8_t buf[64 + 2 + 32];
                memcpy(buf, pr.key.tr, 64U);
                memcpy(buf + 64, pre, 2U);
                memcpy(buf + 66, msg, 32U);
                tpc_fips_h2(mu, 64U, buf, sizeof(buf), NULL, 0U);
            }
            ref_ok =
                reference_attempt(pr.p, &pr.key, nonce[k], mu, ref_sig);
            memset(&req, 0, sizeof(req));
            req.P[0] = pr.P[0];
            req.P[1] = pr.P[1];
            req.net[0] = &pr.onl[0];
            req.net[1] = &pr.onl[1];
            req.msg = msg;
            req.msglen = sizeof(msg);
            req.atts[0] = &atts[k];
            req.atts[1] = &atts[k];
            req.K = 1U;
            CHECK(tpc_pair_sign(&req) == 0, "threads");
            attempts++;
            CHECK(req.rc[0] == req.rc[1],
                  "parties disagree on the outcome");
            CHECK(req.rc[0] == TPC_SIGNED || req.rc[0] == TPC_REJECTED,
                  "honest signing aborted or refused");
            CHECK(
                (req.rc[0] == TPC_SIGNED) == ref_ok,
                "outcome differs from FIPS 204 signing on the same nonce");
            if (req.rc[0] == TPC_SIGNED) {
                CHECK(
                    memcmp(req.sig[0], ref_sig, pr.p->sig_bytes) == 0 &&
                        memcmp(req.sig[1], ref_sig, pr.p->sig_bytes) == 0,
                    "signature differs from FIPS 204 signing on the "
                    "nonce");
                CHECK(tpc_fips_verify(pr.p, req.sig[0], msg, sizeof(msg),
                                      NULL, 0U, pr.P[0]->pk),
                      "mldsa-native verify rejected a protocol signature");
                signed_cnt++;
            }
        }
    }
    printf(
        "%s: %zu signatures from %zu attempts (%zu groups of %zu) with "
        "two-party table gates and commitments; all equal to FIPS 204 "
        "signing on the same nonces and accepted by verify; "
        "preparation %.2f s per attempt (both parties in one process)\n",
        pr.p->name, signed_cnt, attempts, groups, A,
        (double)prep_ns / 1e9 / (double)(groups * A));
    pairing_close(&pr);
    return 0;
}

int main(int argc, char **argv)
{
    int full = 0;
    int pos = 0;
    int lv = 44;
    size_t nsig = 2U;
    size_t A = 3U;
    size_t small_batch = (size_t)1U << 10;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--full") == 0) {
            full = 1;
        } else if (argv[i][0] != '-') {
            if (pos == 0) {
                lv = atoi(argv[i]);
            } else if (pos == 1) {
                nsig = (size_t)strtoul(argv[i], NULL, 10);
            } else if (pos == 2) {
                A = (size_t)strtoul(argv[i], NULL, 10);
            } else {
                fprintf(
                    stderr,
                    "usage: %s [--full] [level] [signatures] [attempts]\n",
                    argv[0]);
                return 2;
            }
            pos++;
        } else {
            fprintf(stderr,
                    "usage: %s [--full] [level] [signatures] [attempts]\n",
                    argv[0]);
            return 2;
        }
    }
    if (full || pos > 0) {
        small_batch = (size_t)1U << 17;
        if (pos < 2) {
            nsig = 50U;
        }
    }
    if (run((tpc_level_t)lv, nsig, A, small_batch) != 0) {
        return 1;
    }
    printf("test_offline: PASS\n");
    return 0;
}
