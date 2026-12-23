/*
 * Communication of authenticated triple generation at n = 2^17 (fast
 * default) or n = 2^20 (--full) for s = 40 and s = 64. The total traffic
 * (both directions, setup excluded) must be within 15% of
 *
 *     4 B^2 + 4 B (B - 1) + 2 (B - 1) + 6 B^2 * c_cot   bits per triple,
 *
 * where 4 B^2 counts the multiplication and derandomisation bits of the
 * B^2 candidates, 4 B (B - 1) the sacrifice openings, 2 (B - 1) the
 * combining openings, and c_cot is the Ferret cost per correlated OT
 * measured in the same run (6 B^2 COTs per triple). With c_cot = 0.2 this
 * is 5.2 B^2 + 4 B (B - 1) + 2 (B - 1).
 */

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bool/tinyot.h"
#include "tinyot_pair.h"

typedef struct {
    size_t n;
    unsigned sec;
    tpc_gf128_t delta;
    tpc_tinyot_stats_t st;
    tpc_triples_t tr;
    int rc;
} job_t;

static int party_main(int party, tpc_net_t *net, void *arg)
{
    job_t *j = (job_t *)arg;
    tpc_tinyot_t *ctx = tpc_tinyot_new(party, net);
    if (ctx == NULL) {
        j->rc = -1;
        return -1;
    }
    tpc_tinyot_delta(ctx, &j->delta);
    tpc_tinyot_reset_stats(ctx);
    j->rc = tpc_tinyot_triples(ctx, j->n, j->sec, &j->tr);
    tpc_tinyot_get_stats(ctx, &j->st);
    tpc_tinyot_free(ctx);
    return j->rc;
}

/* Number of triples violating c = a AND b or a MAC relation. */
static size_t triple_errors(const job_t *j0, const job_t *j1)
{
    const tpc_abits_t *x0[3] = {&j0->tr.a, &j0->tr.b, &j0->tr.c};
    const tpc_abits_t *x1[3] = {&j1->tr.a, &j1->tr.b, &j1->tr.c};
    size_t bad = 0;
    size_t i;
    int k;
    for (i = 0; i < j0->n; i++) {
        unsigned v[3];
        int ok = 1;
        for (k = 0; k < 3; k++) {
            const uint64_t m0 = x0[k]->bit[i] ? ~(uint64_t)0 : 0;
            const uint64_t m1 = x1[k]->bit[i] ? ~(uint64_t)0 : 0;
            v[k] = (unsigned)(x0[k]->bit[i] ^ x1[k]->bit[i]);
            ok &= x0[k]->mac[i].w[0] ==
                  (x1[k]->key[i].w[0] ^ (m0 & j1->delta.w[0]));
            ok &= x0[k]->mac[i].w[1] ==
                  (x1[k]->key[i].w[1] ^ (m0 & j1->delta.w[1]));
            ok &= x1[k]->mac[i].w[0] ==
                  (x0[k]->key[i].w[0] ^ (m1 & j0->delta.w[0]));
            ok &= x1[k]->mac[i].w[1] ==
                  (x0[k]->key[i].w[1] ^ (m1 & j0->delta.w[1]));
        }
        ok &= v[2] == (v[0] & v[1]);
        bad += !ok;
    }
    return bad;
}

static int run_one(unsigned sec, size_t n)
{
    job_t j[2];
    int rc[2];
    int failed = 0;
    memset(j, 0, sizeof(j));
    j[0].n = j[1].n = n;
    j[0].sec = j[1].sec = sec;
    if (tinyot_run_pair(party_main, &j[0], &j[1], rc) != 0 || rc[0] != 0 ||
        rc[1] != 0) {
        printf("FAIL: s = %u: generation failed (rc %d, %d)\n", sec, rc[0],
               rc[1]);
        return 1;
    }
    {
        const double B = (double)tpc_tinyot_bucket_size(sec, n);
        const double dn = (double)n;
        const double cot_bits =
            8.0 * (double)(j[0].st.cot_sent + j[1].st.cot_sent);
        const double proto_bits =
            8.0 * (double)(j[0].st.proto_sent + j[1].st.proto_sent);
        const double c_cot = cot_bits / (double)j[0].st.cot_count;
        const double total = (cot_bits + proto_bits) / dn;
        const double explicit_model =
            4.0 * B * B + 4.0 * B * (B - 1.0) + 2.0 * (B - 1.0);
        const double model = explicit_model + 6.0 * B * B * 0.2;
        const double target = explicit_model + 6.0 * B * B * c_cot;
        const double dev = (total - target) / target;
        const size_t bad = triple_errors(&j[0], &j[1]);
        printf("s = %u, B = %.0f, n = %zu\n", sec, B, n);
        printf(
            "  measured Ferret cost        : %.4f bits/COT "
            "(%llu COTs, both directions)\n",
            c_cot, (unsigned long long)j[0].st.cot_count);
        printf("  COT traffic                 : %8.2f bits/triple\n",
               cot_bits / dn);
        printf(
            "  explicit traffic            : %8.2f bits/triple "
            "(model %.2f)\n",
            proto_bits / dn, explicit_model);
        printf("  total, both directions      : %8.2f bits/triple\n",
               total);
        printf(
            "  model at measured COT cost  : %8.2f bits/triple "
            "(deviation %+.2f%%)\n",
            target, 100.0 * dev);
        printf("  model at 0.2 bits/COT       : %8.2f bits/triple\n",
               model);
        printf(
            "  setup (one-time, both dirs) : %llu bytes\n",
            (unsigned long long)(j[0].st.setup_sent + j[1].st.setup_sent));
        if (fabs(dev) > 0.15) {
            printf(
                "FAIL: s = %u: total deviates from the model by more than "
                "15%%\n",
                sec);
            failed = 1;
        }
        if (bad != 0) {
            printf("FAIL: s = %u: %zu incorrect triples\n", sec, bad);
            failed = 1;
        }
    }
    tpc_triples_release(&j[0].tr);
    tpc_triples_release(&j[1].tr);
    return failed;
}

int main(int argc, char **argv)
{
    unsigned log2_n = 17U;
    int full = 0;
    int have_log2 = 0;
    size_t n;
    int failed = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--full") == 0) {
            full = 1;
        } else if (argv[i][0] != '-' && !have_log2) {
            log2_n = (unsigned)strtoul(argv[i], NULL, 10);
            have_log2 = 1;
        } else {
            fprintf(stderr, "usage: %s [--full] [log2_n]\n", argv[0]);
            return 2;
        }
    }
    if (full && !have_log2) {
        log2_n = 20U;
    }
    if (log2_n < 10U || log2_n > 24U) {
        fprintf(stderr, "usage: %s [--full] [log2_n in 10..24]\n",
                argv[0]);
        return 2;
    }
    n = (size_t)1U << log2_n;
    failed |= run_one(40, n);
    failed |= run_one(64, n);
    if (failed) {
        return 1;
    }
    printf("test_tinyot_comm: all checks passed\n");
    return 0;
}
