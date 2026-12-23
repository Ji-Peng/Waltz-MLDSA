/*
 * Authenticated AND triple generation: communication per triple (both
 * directions) and throughput, for s = 40 and s = 64. The two parties run
 * as threads of this process over TCP on the loopback interface.
 *
 * Usage: bench_tinyot [log2_n] [reps]   (defaults: 20, 1)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bool/tinyot.h"
#include "tinyot_pair.h"

typedef struct {
    size_t n;
    unsigned sec;
    int reps;
    tpc_tinyot_stats_t st;
    double seconds;
    int rc;
} job_t;

static int party_main(int party, tpc_net_t *net, void *arg)
{
    job_t *j = (job_t *)arg;
    int r;
    tpc_tinyot_t *ctx = tpc_tinyot_new(party, net);
    if (ctx == NULL) {
        j->rc = -1;
        return -1;
    }
    tpc_tinyot_reset_stats(ctx);
    j->rc = 0;
    {
        const uint64_t t0 = tpc_net_now_ns();
        for (r = 0; r < j->reps && j->rc == 0; r++) {
            tpc_triples_t tr;
            j->rc = tpc_tinyot_triples(ctx, j->n, j->sec, &tr);
            tpc_triples_release(&tr);
        }
        j->seconds = (double)(tpc_net_now_ns() - t0) * 1e-9;
    }
    tpc_tinyot_get_stats(ctx, &j->st);
    tpc_tinyot_free(ctx);
    return j->rc;
}

int main(int argc, char **argv)
{
    const int logn = argc > 1 ? atoi(argv[1]) : 20;
    const int reps = argc > 2 ? atoi(argv[2]) : 1;
    const unsigned secs[2] = {40, 64};
    int i;
    if (logn < 4 || logn > 26 || reps < 1) {
        fprintf(stderr, "usage: %s [log2_n (4..26)] [reps]\n", argv[0]);
        return 2;
    }
    printf("%4s %3s %10s %12s %12s %12s %10s %14s\n", "s", "B", "n",
           "bits/triple", "model(0.2)", "COT b/COT", "seconds",
           "triples/s");
    for (i = 0; i < 2; i++) {
        job_t j[2];
        int rc[2];
        memset(j, 0, sizeof(j));
        j[0].n = j[1].n = (size_t)1 << logn;
        j[0].sec = j[1].sec = secs[i];
        j[0].reps = j[1].reps = reps;
        if (tinyot_run_pair(party_main, &j[0], &j[1], rc) != 0 ||
            rc[0] != 0 || rc[1] != 0) {
            fprintf(stderr, "s = %u: generation failed\n", secs[i]);
            return 1;
        }
        {
            const double B =
                (double)tpc_tinyot_bucket_size(secs[i], j[0].n);
            const double total_n = (double)j[0].n * reps;
            const double bytes =
                (double)(j[0].st.cot_sent + j[0].st.proto_sent +
                         j[1].st.cot_sent + j[1].st.proto_sent);
            const double cot_bits =
                8.0 * (double)(j[0].st.cot_sent + j[1].st.cot_sent);
            const double model =
                5.2 * B * B + 4.0 * B * (B - 1.0) + 2.0 * (B - 1.0);
            const double t =
                j[0].seconds > j[1].seconds ? j[0].seconds : j[1].seconds;
            printf("%4u %3.0f %10zu %12.2f %12.2f %12.4f %10.3f %14.0f\n",
                   secs[i], B, j[0].n, 8.0 * bytes / total_n, model,
                   cot_bits / (double)j[0].st.cot_count, t, total_n / t);
            printf(
                "     explicit %.2f + COT %.2f bits/triple; one-time "
                "setup %llu bytes (both directions)\n",
                8.0 * (double)(j[0].st.proto_sent + j[1].st.proto_sent) /
                    total_n,
                cot_bits / total_n,
                (unsigned long long)(j[0].st.setup_sent +
                                     j[1].st.setup_sent));
        }
    }
    return 0;
}
