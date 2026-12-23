/*
 * End-to-end test of two-party ML-DSA-44 signing with the real offline
 * preprocessing path (triples, GMW circuit evaluation, group range-flag
 * checked opening, Galois-ring commitments with consistency proofs, and
 * table gates) followed by three-round online signing and unmodified
 * FIPS 204 verification.
 *
 * Also tests cheating detection when P1 inputs an out-of-range nonce
 * share (R = q + 5000): the group must abort at the range-flag check and
 * permanently retire the pairing.
 *
 * Usage: test_e2e [--full] [signatures]
 *   Default runs a fast configuration (1 signature, test-only small
 *   triple batch for keygen and cheat range test, production A = 3 group
 *   of 1,130,751 triples at s = 64). Pass --full for the full run (20
 *   signatures, production 2^20 batch floor on keygen).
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

#define FAST_SMALL_BATCH ((size_t)1U << 10)
#define FULL_CHEAT_BATCH ((size_t)1U << 19)

static uint64_t cat_bytes(const tpc_off_meter_t m0[TPC_OFF_NCAT],
                          const tpc_off_meter_t m1[TPC_OFF_NCAT],
                          tpc_off_cat_t c)
{
    return m0[c].sent + m1[c].sent;
}

static int run_honest(size_t nsig, size_t small_batch)
{
    static pairing_t pr;
    static tpc_pair_req_t req;
    tpc_off_opts_t opts;
    tpc_off_meter_t m[2][TPC_OFF_NCAT];
    size_t A;
    size_t signed_cnt = 0U;
    size_t attempts = 0U;
    size_t groups = 0U;
    uint64_t prep_ns = 0U;
    uint64_t wire_before;
    uint64_t wire_after;
    int rc[2];

    memset(&opts, 0, sizeof(opts));
    opts.sec = 64U;
    CHECK(pairing_open_real_ex(&pr, TPC_LEVEL_44, &opts, small_batch) == 0,
          "pairing setup and distributed keygen");
    tpc_test_party_allow_no_state(pr.P[0], 1);
    tpc_test_party_allow_no_state(pr.P[1], 1);
    CHECK(memcmp(pr.P[0]->pk, pr.P[1]->pk, pr.p->pk_bytes) == 0,
          "parties disagree on generated public key");
    A = tpc_off_default_group(pr.p);
    CHECK(A == 3U, "ML-DSA-44 default group size must be 3");

    tpc_off_reset_meters(pr.o[0]);
    tpc_off_reset_meters(pr.o[1]);
    wire_before = pr.net[0].total_bytes_sent + pr.net[1].total_bytes_sent;

    while (signed_cnt < nsig) {
        uint32_t atts[16];
        size_t k;
        CHECK(pairing_prepare_real(&pr, A, atts, rc) == 0,
              "prepare harness");
        CHECK(rc[0] == 0 && rc[1] == 0,
              "honest group preparation aborted");
        prep_ns += pr.ns[0] > pr.ns[1] ? pr.ns[0] : pr.ns[1];
        groups++;

        for (k = 0U; k < A && signed_cnt < nsig; k++) {
            uint8_t msg[32];
            size_t i;
            for (i = 0U; i < sizeof(msg); i++) {
                msg[i] = (uint8_t)(attempts * 17U + i + 3U);
            }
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
            CHECK(tpc_pair_sign(&req) == 0, "online signing threads");
            attempts++;
            CHECK(req.rc[0] == req.rc[1],
                  "parties disagree on online outcome");
            CHECK(req.rc[0] == TPC_SIGNED || req.rc[0] == TPC_REJECTED,
                  "honest online signing aborted or refused");
            if (req.rc[0] == TPC_SIGNED) {
                CHECK(memcmp(req.sig[0], req.sig[1], pr.p->sig_bytes) == 0,
                      "parties produced different signatures");
                CHECK(tpc_fips_verify(pr.p, req.sig[0], msg, sizeof(msg),
                                      NULL, 0U, pr.P[0]->pk),
                      "FIPS 204 verify rejected protocol signature");
                signed_cnt++;
            }
        }
    }

    wire_after = pr.net[0].total_bytes_sent + pr.net[1].total_bytes_sent;
    tpc_off_get_meters(pr.o[0], m[0]);
    tpc_off_get_meters(pr.o[1], m[1]);

    {
        double total_att = (double)(groups * A);
        uint64_t b_triples = cat_bytes(m[0], m[1], TPC_OFF_TRIPLES);
        uint64_t b_gmw = cat_bytes(m[0], m[1], TPC_OFF_GMW) +
                         cat_bytes(m[0], m[1], TPC_OFF_FLAGS);
        uint64_t b_flags = cat_bytes(m[0], m[1], TPC_OFF_FLAGS);
        uint64_t b_tables = cat_bytes(m[0], m[1], TPC_OFF_ONEHOT) +
                            cat_bytes(m[0], m[1], TPC_OFF_ROW_COT) +
                            cat_bytes(m[0], m[1], TPC_OFF_ROW_PROD) +
                            cat_bytes(m[0], m[1], TPC_OFF_ROW_CHECK) +
                            cat_bytes(m[0], m[1], TPC_OFF_EQ) +
                            cat_bytes(m[0], m[1], TPC_OFF_ROW_OPEN);
        uint64_t b_commits = cat_bytes(m[0], m[1], TPC_OFF_MASK_INPUT) +
                             cat_bytes(m[0], m[1], TPC_OFF_COMMIT) +
                             cat_bytes(m[0], m[1], TPC_OFF_LINK_MASK) +
                             cat_bytes(m[0], m[1], TPC_OFF_LINK_OPEN) +
                             cat_bytes(m[0], m[1], TPC_OFF_LINK_PROOF);
        uint64_t b_coins = cat_bytes(m[0], m[1], TPC_OFF_COIN);
        uint64_t b_sum =
            b_triples + b_gmw + b_tables + b_commits + b_coins;
        uint64_t b_wire = wire_after - wire_before;

        /* Exactly one triple batch of 1,130,751 triples per group. */
        CHECK(m[0][TPC_OFF_TRIPLES].ands == groups * 1130751ULL,
              "unexpected triple batch count per group");
        CHECK(b_sum == b_wire,
              "phase byte counters do not sum to wire bytes");

        printf(
            "%s e2e (real offline + C_kg keygen, s = 64, groups of "
            "%zu):\n",
            pr.p->name, A);
        printf(
            "  signatures: %zu / %zu attempts (%zu groups, %.2f s/att)\n",
            signed_cnt, attempts, groups,
            (double)prep_ns / 1e9 / total_att);
        printf("  offline bytes per attempt (both parties):\n");
        printf("    triples     : %10.0f B (%5.2f MB)\n",
               (double)b_triples / total_att,
               (double)b_triples / total_att / 1e6);
        printf("    GMW         : %10.0f B (%5.2f MB)  (flags: %.0f B)\n",
               (double)b_gmw / total_att, (double)b_gmw / total_att / 1e6,
               (double)b_flags / total_att);
        printf("    table gates : %10.0f B (%5.2f MB)\n",
               (double)b_tables / total_att,
               (double)b_tables / total_att / 1e6);
        printf("    commitments : %10.0f B (%5.2f MB)\n",
               (double)b_commits / total_att,
               (double)b_commits / total_att / 1e6);
        printf("    coins       : %10.0f B (%5.2f MB)\n",
               (double)b_coins / total_att,
               (double)b_coins / total_att / 1e6);
        printf("    total       : %10.0f B (%5.2f MB)\n",
               (double)b_sum / total_att, (double)b_sum / total_att / 1e6);
    }

    pairing_close(&pr);
    return 0;
}

static int run_cheat_range(size_t small_batch)
{
    static pairing_t pr;
    tpc_off_opts_t opts;
    tpc_off_meter_t m[2][TPC_OFF_NCAT];
    uint32_t atts[4];
    uint64_t sent_after_abort;
    int rc[2];

    memset(&opts, 0, sizeof(opts));
    opts.sec = 64U;
    /* Smaller batch for the cheating test to keep it fast. */
    CHECK(pairing_open_real_ex(&pr, TPC_LEVEL_44, &opts, small_batch) == 0,
          "cheating test pairing setup");
    tpc_off_reset_meters(pr.o[0]);
    tpc_off_reset_meters(pr.o[1]);

    /* P1 injects R = q + 5000 on one coefficient. */
    tpc_off_inject_fault(pr.o[1], TPC_OFF_FAULT_NONCE_RANGE, 42U);
    CHECK(pairing_prepare_real(&pr, 1U, atts, rc) == 0,
          "cheating test harness");

    tpc_off_get_meters(pr.o[0], m[0]);
    tpc_off_get_meters(pr.o[1], m[1]);

    CHECK(rc[0] != 0, "honest P0 did not abort on R = q + 5000");
    CHECK(tpc_off_dead(pr.o[0]), "honest P0 offline context still alive");
    CHECK(pr.P[0]->dead && pr.P[0]->natts == 0U,
          "honest P0 party record not retired");
    /* Must have aborted right at the flag check, before commit/tables. */
    CHECK(m[0][TPC_OFF_FLAGS].sent > 0U,
          "group did not reach the range-flag check");
    CHECK(m[0][TPC_OFF_COMMIT].sent == 0U,
          "commitments ran after failed range-flag check");
    CHECK(m[0][TPC_OFF_ROW_PROD].sent == 0U,
          "table gates ran after failed range-flag check");

    /* Further calls on the dead pairing must fail without sending. */
    sent_after_abort = pr.net[0].total_bytes_sent;
    CHECK(tpc_off_prepare_group(pr.o[0], pr.P[0], 1U, atts) != 0,
          "dead pairing accepted another preparation group");
    CHECK(pr.net[0].total_bytes_sent == sent_after_abort,
          "dead pairing sent bytes on refused call");

    printf(
        "cheat test (P1 inputs R = q + 5000): P0 aborted at flag check "
        "(rc %d, %d); pairing retired\n",
        rc[0], rc[1]);

    pairing_close(&pr);
    return 0;
}

int main(int argc, char **argv)
{
    int full = 0;
    int have_nsig = 0;
    size_t nsig = 1U;
    size_t honest_batch;
    size_t cheat_batch;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--full") == 0) {
            full = 1;
        } else if (argv[i][0] != '-' && !have_nsig) {
            nsig = (size_t)strtoul(argv[i], NULL, 10);
            have_nsig = 1;
        } else {
            fprintf(stderr, "usage: %s [--full] [signatures]\n", argv[0]);
            return 2;
        }
    }
    if (full && !have_nsig) {
        nsig = 20U;
    }
    if (nsig == 0U) {
        fprintf(stderr, "usage: %s [--full] [signatures]\n", argv[0]);
        return 2;
    }
    if (full || have_nsig) {
        honest_batch = 0U;
        cheat_batch = FULL_CHEAT_BATCH;
    } else {
        honest_batch = FAST_SMALL_BATCH;
        cheat_batch = FAST_SMALL_BATCH;
    }
    if (run_honest(nsig, honest_batch) != 0) {
        return 1;
    }
    if (run_cheat_range(cheat_batch) != 0) {
        return 1;
    }
    printf("test_e2e: PASS\n");
    return 0;
}
