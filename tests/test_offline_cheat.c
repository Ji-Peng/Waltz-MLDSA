/*
 * Preprocessing with a deviating party. For every check of the protocol
 * one party deviates once (tpc_off_inject_fault) while preparing an
 * attempt; the honest party must abort, and the abort must be fatal for
 * the pairing: the honest context is dead, its party record is retired
 * and holds no prepared attempt, and a further preparation request is
 * refused without sending a byte. Each case uses a fresh pairing.
 *
 * Usage: test_offline_cheat [--full] [level 44|65|87]
 *   Default runs all 18 cheating cases (9 faults x both parties) with
 *   s = 40 and the minimum triple batch. Pass --full for s = 64 with
 *   batch 2^16.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "offline_pair.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            return 1;                                                 \
        }                                                             \
    } while (0)

typedef struct {
    tpc_off_fault_t f;
    const char *what;
    size_t index;
} fault_case_t;

static const fault_case_t cases[] = {
    {TPC_OFF_FAULT_ROW_PRODUCT,
     "flipped bit of a row-triple product share", 12345U},
    {TPC_OFF_FAULT_ROW_CHECK,
     "flipped bit of the keyed check message of every row", 777U},
    {TPC_OFF_FAULT_EQ_VALUE, "flipped bit of the hashed check value", 3U},
    {TPC_OFF_FAULT_ROW_OPEN, "flipped opened share after the permutation",
     4242U},
    {TPC_OFF_FAULT_ONEHOT, "flipped MAC bit in a one-hot AND opening",
     99U},
    {TPC_OFF_FAULT_COMMIT,
     "flipped bit of a commitment correction (one repetition)", 1000U},
    {TPC_OFF_FAULT_COMMIT_VALUE,
     "commitment to r + 1 instead of the mask share r (all repetitions)",
     2000U},
    {TPC_OFF_FAULT_LINK_OPEN, "opened subset sum off by one", 17U},
    {TPC_OFF_FAULT_LINK_PROOF,
     "wrong committed carry in a subset-sum proof", 5000U},
};

static int one_case(tpc_level_t lv, const fault_case_t *c, int cheater,
                    unsigned sec, size_t small_batch)
{
    static pairing_t pr;
    tpc_off_opts_t opts;
    int honest = 1 - cheater;
    int rc[2];
    uint32_t att;
    uint64_t sent;
    tpc_off_attempt_in_t dummy;

    memset(&opts, 0, sizeof(opts));
    opts.sec = sec;
    CHECK(pairing_open_ex(
              &pr, lv, &opts,
              (uint8_t)((unsigned)c->f + 16U * (unsigned)cheater),
              small_batch) == 0,
          "pairing");
    tpc_off_inject_fault(pr.o[cheater], c->f, c->index);
    CHECK(pairing_prepare(&pr, 1U, &att, NULL, rc) == 0, "harness");
    CHECK(rc[honest] != 0, "honest party accepted a deviation");
    CHECK(tpc_off_dead(pr.o[honest]), "honest context still alive");
    CHECK(pr.P[honest]->dead && pr.P[honest]->natts == 0U,
          "honest party record not retired");
    /* refused without communication */
    sent = pr.net[honest].total_bytes_sent;
    memset(&dummy, 0, sizeof(dummy));
    CHECK(
        tpc_off_prepare(pr.o[honest], pr.P[honest], 1U, &dummy, &att) != 0,
        "dead pairing prepared again");
    CHECK(pr.net[honest].total_bytes_sent == sent,
          "dead pairing sent bytes");
    printf("  P%d %-66s -> P%d aborts (cheater %s); pairing retired\n",
           cheater, c->what, honest,
           rc[cheater] != 0 ? "aborts too" : "completes");
    pairing_close(&pr);
    return 0;
}

int main(int argc, char **argv)
{
    int full = 0;
    int have_lv = 0;
    tpc_level_t lv = TPC_LEVEL_44;
    unsigned sec;
    size_t small_batch;
    size_t k;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--full") == 0) {
            full = 1;
        } else if (argv[i][0] != '-' && !have_lv) {
            lv = (tpc_level_t)atoi(argv[i]);
            have_lv = 1;
        } else {
            fprintf(stderr, "usage: %s [--full] [level 44|65|87]\n",
                    argv[0]);
            return 2;
        }
    }
    sec = full ? 64U : 40U;
    small_batch = full ? ((size_t)1U << 16) : ((size_t)1U << 10);
    printf("%s (s = %u), one deviation per pairing:\n",
           tpc_params_get(lv)->name, sec);
    for (k = 0U; k < sizeof(cases) / sizeof(cases[0]); k++) {
        if (one_case(lv, &cases[k], 1, sec, small_batch) != 0 ||
            one_case(lv, &cases[k], 0, sec, small_batch) != 0) {
            return 1;
        }
    }
    printf("test_offline_cheat: PASS\n");
    return 0;
}
