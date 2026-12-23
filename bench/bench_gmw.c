/*
 * Full per-attempt offline preprocessing benchmark for ML-DSA-44 over
 * malicious-secure two-party GMW (TinyOT / Ferret COT).
 *
 * One ML-DSA-44 attempt evaluates in parallel:
 *   - l * N = 1,024 instances of mldsa44/z_coeff  (152 ANDs each, depth
 * 45)
 *   - k * N = 1,024 instances of mldsa44/w_coeff  (287 ANDs each, depth
 * 93)
 *   - 1 instance of shared/feq_256                (255 ANDs,      depth 8)
 * for a total of 449,791 AND triples and 84,224 random authenticated input
 * bits in 93 AND depth rounds.
 *
 * Usage: bench_gmw [reps] [sec]   (defaults: reps=1, sec=0 runs 40 and 64)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bool/gmw.h"
#include "params.h"
#include "prg.h"
#include "tinyot_pair.h"

static int find_netlist(const char *rel, char *buf, size_t cap)
{
    FILE *fp;
    snprintf(buf, cap, "tools/circuit/netlists/%s", rel);
    fp = fopen(buf, "rb");
    if (fp != NULL) {
        fclose(fp);
        return 0;
    }
    snprintf(buf, cap, "../tools/circuit/netlists/%s", rel);
    fp = fopen(buf, "rb");
    if (fp != NULL) {
        fclose(fp);
        return 0;
    }
    return -1;
}

static int load_circ(const char *bristol_rel, const char *meta_rel,
                     tpc_gmw_circuit_t *out)
{
    char bp[256];
    char mp[256];
    if (find_netlist(bristol_rel, bp, sizeof(bp)) != 0 ||
        find_netlist(meta_rel, mp, sizeof(mp)) != 0) {
        return -1;
    }
    return tpc_gmw_circuit_load(bp, mp, out);
}

typedef struct {
    const tpc_gmw_circuit_t *z_circ;
    const tpc_gmw_circuit_t *w_circ;
    const tpc_gmw_circuit_t *eq_circ;
    size_t n_z;
    size_t n_w;
    unsigned sec;
    int reps;
    /* Measured totals across `reps` attempts */
    uint64_t setup_sent;
    uint64_t triple_sent;
    uint64_t gmw_sent;
    double triple_sec;
    double gmw_sec;
    tpc_tinyot_stats_t tot_stats;
    tpc_gmw_stats_t gmw_stats;
    int rc;
} bench_arg_t;

static int party_bench_main(int party, tpc_net_t *net, void *arg)
{
    bench_arg_t *b = (bench_arg_t *)arg;
    tpc_tinyot_t *tot = NULL;
    tpc_gmw_t gmw;
    tpc_gmw_job_t jobs[3];
    tpc_abits_t sec_z;
    tpc_abits_t sec_w;
    uint8_t *in_z = NULL;
    uint8_t *in_w = NULL;
    uint8_t *in_eq = NULL;
    uint8_t *both_z = NULL;
    uint8_t *both_w = NULL;
    uint8_t *both_eq = NULL;
    uint8_t *priv_z = NULL;
    size_t need_triples = 0U;
    size_t need_abits = 0U;
    const tpc_gmw_in_owner_t own_in =
        party == 0 ? TPC_GMW_IN_P0 : TPC_GMW_IN_P1;
    int r;

    memset(&sec_z, 0, sizeof(sec_z));
    memset(&sec_w, 0, sizeof(sec_w));
    b->rc = -1;

    tot = tpc_tinyot_new(party, net);
    if (tot == NULL) {
        return -1;
    }
    {
        tpc_tinyot_stats_t st;
        tpc_tinyot_get_stats(tot, &st);
        b->setup_sent = st.setup_sent;
    }
    if (tpc_gmw_init(&gmw, party, net, tot, b->sec) != 0) {
        tpc_tinyot_free(tot);
        return -1;
    }

    /* Prepare deterministic dummy private inputs for one attempt. */
    {
        const size_t n_in_z =
            (size_t)tpc_gmw_circuit_in_bits(b->z_circ, own_in) * b->n_z;
        const size_t n_in_w =
            (size_t)tpc_gmw_circuit_in_bits(b->w_circ, own_in) * b->n_w;
        const size_t n_in_eq =
            (size_t)tpc_gmw_circuit_in_bits(b->eq_circ, own_in);
        const size_t n_both_z =
            (size_t)tpc_gmw_circuit_out_bits(b->z_circ, TPC_GMW_OUT_BOTH) *
            b->n_z;
        const size_t n_both_w =
            (size_t)tpc_gmw_circuit_out_bits(b->w_circ, TPC_GMW_OUT_BOTH) *
            b->n_w;
        const size_t n_both_eq =
            (size_t)tpc_gmw_circuit_out_bits(b->eq_circ, TPC_GMW_OUT_BOTH);
        const size_t n_priv_z = party == 0
                                    ? (size_t)tpc_gmw_circuit_out_bits(
                                          b->z_circ, TPC_GMW_OUT_P0) *
                                          b->n_z
                                    : 0U;
        tpc_prg_t prg;
        uint8_t seed[TPC_PRG_SEED_BYTES] = {0};
        size_t i;

        seed[0] = (uint8_t)(party + 1);
        tpc_prg_init(&prg, seed, 0x44ULL);

        in_z = (uint8_t *)calloc(n_in_z ? n_in_z : 1U, 1U);
        in_w = (uint8_t *)calloc(n_in_w ? n_in_w : 1U, 1U);
        in_eq = (uint8_t *)calloc(n_in_eq ? n_in_eq : 1U, 1U);
        both_z = (uint8_t *)calloc(n_both_z ? n_both_z : 1U, 1U);
        both_w = (uint8_t *)calloc(n_both_w ? n_both_w : 1U, 1U);
        both_eq = (uint8_t *)calloc(n_both_eq ? n_both_eq : 1U, 1U);
        if (n_priv_z > 0U) {
            priv_z = (uint8_t *)calloc(n_priv_z, 1U);
        }
        if (in_z == NULL || in_w == NULL || in_eq == NULL ||
            both_z == NULL || both_w == NULL || both_eq == NULL ||
            (n_priv_z > 0U && priv_z == NULL)) {
            goto cleanup;
        }
        tpc_prg_bytes(&prg, in_z, n_in_z);
        tpc_prg_bytes(&prg, in_w, n_in_w);
        tpc_prg_bytes(&prg, in_eq, n_in_eq);
        for (i = 0U; i < n_in_z; i++) {
            in_z[i] &= 1U;
        }
        for (i = 0U; i < n_in_w; i++) {
            in_w[i] &= 1U;
        }
        for (i = 0U; i < n_in_eq; i++) {
            in_eq[i] &= 1U;
        }
        tpc_prg_release(&prg);
    }

    memset(jobs, 0, sizeof(jobs));
    jobs[0].circuit = b->z_circ;
    jobs[0].n_inst = b->n_z;
    jobs[0].in_priv = in_z;
    jobs[0].out_both = both_z;
    jobs[0].out_priv = priv_z;
    jobs[0].out_secret = &sec_z;

    jobs[1].circuit = b->w_circ;
    jobs[1].n_inst = b->n_w;
    jobs[1].in_priv = in_w;
    jobs[1].out_both = both_w;
    jobs[1].out_secret = &sec_w;

    jobs[2].circuit = b->eq_circ;
    jobs[2].n_inst = 1U;
    jobs[2].in_priv = in_eq;
    jobs[2].out_both = both_eq;

    if (tpc_gmw_material_needed(jobs, 3U, &need_triples, &need_abits) !=
        0) {
        goto cleanup;
    }

    tpc_tinyot_reset_stats(tot);
    tpc_gmw_reset_stats(&gmw);
    b->rc = 0;

    for (r = 0; r < b->reps; r++) {
        tpc_triples_t tr;
        tpc_abits_t ab;
        tpc_gmw_material_t mat;
        uint64_t t0;
        uint64_t s0;

        memset(&tr, 0, sizeof(tr));
        memset(&ab, 0, sizeof(ab));

        /* Stage 1: Triple and input-abit generation. */
        t0 = tpc_net_now_ns();
        s0 = net->total_bytes_sent;
        if (tpc_tinyot_triples(tot, need_triples, b->sec, &tr) != 0 ||
            tpc_tinyot_abits(tot, need_abits, &ab) != 0) {
            tpc_triples_release(&tr);
            tpc_abits_release(&ab);
            b->rc = -1;
            break;
        }
        b->triple_sec += (double)(tpc_net_now_ns() - t0) * 1e-9;
        b->triple_sent += net->total_bytes_sent - s0;

        /* Stage 2: Parallel GMW evaluation of the full attempt circuit. */
        memset(&mat, 0, sizeof(mat));
        mat.triples = &tr;
        mat.abits = &ab;

        t0 = tpc_net_now_ns();
        s0 = net->total_bytes_sent;
        if (tpc_gmw_eval_multi(&gmw, jobs, 3U, &mat) != 0) {
            tpc_triples_release(&tr);
            tpc_abits_release(&ab);
            b->rc = -1;
            break;
        }
        b->gmw_sec += (double)(tpc_net_now_ns() - t0) * 1e-9;
        b->gmw_sent += net->total_bytes_sent - s0;

        tpc_abits_release(&sec_z);
        tpc_abits_release(&sec_w);
        tpc_abits_release(&ab);
        tpc_triples_release(&tr);
    }

    tpc_tinyot_get_stats(tot, &b->tot_stats);
    b->gmw_stats = gmw.stats;

cleanup:
    tpc_abits_release(&sec_z);
    tpc_abits_release(&sec_w);
    free(priv_z);
    free(both_eq);
    free(both_w);
    free(both_z);
    free(in_eq);
    free(in_w);
    free(in_z);
    tpc_tinyot_free(tot);
    return b->rc;
}

static int run_sec(const tpc_gmw_circuit_t *z_circ,
                   const tpc_gmw_circuit_t *w_circ,
                   const tpc_gmw_circuit_t *eq_circ, size_t n_z,
                   size_t n_w, unsigned sec, int reps)
{
    bench_arg_t b[2];
    int rc[2];
    int i;

    memset(b, 0, sizeof(b));
    for (i = 0; i < 2; i++) {
        b[i].z_circ = z_circ;
        b[i].w_circ = w_circ;
        b[i].eq_circ = eq_circ;
        b[i].n_z = n_z;
        b[i].n_w = n_w;
        b[i].sec = sec;
        b[i].reps = reps;
    }
    if (tinyot_run_pair(party_bench_main, &b[0], &b[1], rc) != 0 ||
        rc[0] != 0 || rc[1] != 0) {
        fprintf(stderr, "s = %u: benchmark failed (rc %d, %d)\n", sec,
                rc[0], rc[1]);
        return -1;
    }

    {
        const double dreps = (double)reps;
        const double ands = (double)b[0].gmw_stats.and_gates / dreps;
        const double tr_bytes =
            (double)(b[0].triple_sent + b[1].triple_sent) / dreps;
        const double gmw_bytes =
            (double)(b[0].gmw_sent + b[1].gmw_sent) / dreps;
        const double tot_bytes = tr_bytes + gmw_bytes;
        const double tr_ms =
            1000.0 *
            (b[0].triple_sec > b[1].triple_sec ? b[0].triple_sec
                                               : b[1].triple_sec) /
            dreps;
        const double gmw_ms =
            1000.0 *
            (b[0].gmw_sec > b[1].gmw_sec ? b[0].gmw_sec : b[1].gmw_sec) /
            dreps;
        const double tot_ms = tr_ms + gmw_ms;
        const double in_b = (double)(b[0].gmw_stats.input_sent +
                                     b[1].gmw_stats.input_sent) /
                            dreps;
        const double and_b =
            (double)(b[0].gmw_stats.and_sent + b[1].gmw_stats.and_sent) /
            dreps;
        const double out_b = (double)(b[0].gmw_stats.output_sent +
                                      b[1].gmw_stats.output_sent) /
                             dreps;
        const double chk_b = (double)(b[0].gmw_stats.check_sent +
                                      b[1].gmw_stats.check_sent) /
                             dreps;
        const int bsz = tpc_tinyot_bucket_size(sec, (size_t)ands);

        printf(
            "\n=== Statistical security s = %u (bucket B = %d, reps = "
            "%d) ===\n",
            sec, bsz, reps);
        printf(
            "  Triple + abit gen : %10.0f B (%6.2f MB)  |  %8.2f ms"
            "  (%.2f bits/AND)\n",
            tr_bytes, tr_bytes / (1024.0 * 1024.0), tr_ms,
            8.0 * tr_bytes / ands);
        printf(
            "  GMW evaluation    : %10.0f B (%6.2f MB)  |  %8.2f ms"
            "  (%.4f bits/AND online)\n",
            gmw_bytes, gmw_bytes / (1024.0 * 1024.0), gmw_ms,
            8.0 * gmw_bytes / ands);
        printf(
            "    breakdown       : input %.0f B, AND %.0f B (%.4f b/AND"
            " in %llu rounds), output %.0f B, check %.0f B\n",
            in_b, and_b, 8.0 * and_b / ands,
            (unsigned long long)(b[0].gmw_stats.and_rounds /
                                 (uint64_t)reps),
            out_b, chk_b);
        printf(
            "  Total per attempt : %10.0f B (%6.2f MB)  |  %8.2f ms"
            "  (%.2f bits/AND)\n",
            tot_bytes, tot_bytes / (1024.0 * 1024.0), tot_ms,
            8.0 * tot_bytes / ands);
        printf(
            "  One-time setup    : %10llu B (both directions, excluded)\n",
            (unsigned long long)(b[0].setup_sent + b[1].setup_sent));
    }
    return 0;
}

int main(int argc, char **argv)
{
    const int reps = argc > 1 ? atoi(argv[1]) : 1;
    const int sec_arg = argc > 2 ? atoi(argv[2]) : 0;
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    const size_t n_z = p->l * p->N;
    const size_t n_w = p->k * p->N;
    tpc_gmw_circuit_t z_circ;
    tpc_gmw_circuit_t w_circ;
    tpc_gmw_circuit_t eq_circ;
    int rc = 0;

    if (reps < 1 || (sec_arg != 0 && (sec_arg < 1 || sec_arg > 128))) {
        fprintf(stderr, "usage: %s [reps] [sec (0 for 40 and 64)]\n",
                argv[0]);
        return 2;
    }
    if (load_circ("mldsa44/z_coeff.bristol", "mldsa44/z_coeff.meta.json",
                  &z_circ) != 0 ||
        load_circ("mldsa44/w_coeff.bristol", "mldsa44/w_coeff.meta.json",
                  &w_circ) != 0 ||
        load_circ("shared/feq_256.bristol", "shared/feq_256.meta.json",
                  &eq_circ) != 0) {
        fprintf(stderr, "failed to load ML-DSA-44 netlists\n");
        return 1;
    }

    {
        tpc_gmw_job_t jobs[3];
        size_t need_tr = 0U;
        size_t need_ab = 0U;
        memset(jobs, 0, sizeof(jobs));
        jobs[0].circuit = &z_circ;
        jobs[0].n_inst = n_z;
        jobs[1].circuit = &w_circ;
        jobs[1].n_inst = n_w;
        jobs[2].circuit = &eq_circ;
        jobs[2].n_inst = 1U;
        (void)tpc_gmw_material_needed(jobs, 3U, &need_tr, &need_ab);
        printf(
            "ML-DSA-44 full per-attempt preprocessing (loopback TCP):\n");
        printf(
            "  %zu x z_coeff (%u AND, depth %u) + %zu x w_coeff (%u AND,"
            " depth %u) + 1 x feq_256 (%u AND, depth %u)\n",
            n_z, z_circ.num_and, z_circ.and_depth, n_w, w_circ.num_and,
            w_circ.and_depth, eq_circ.num_and, eq_circ.and_depth);
        printf("  total: %zu AND triples, %zu random input abits\n",
               need_tr, need_ab);
    }

    if (sec_arg == 0) {
        rc |= run_sec(&z_circ, &w_circ, &eq_circ, n_z, n_w, 40U, reps);
        rc |= run_sec(&z_circ, &w_circ, &eq_circ, n_z, n_w, 64U, reps);
    } else {
        rc |= run_sec(&z_circ, &w_circ, &eq_circ, n_z, n_w,
                      (unsigned)sec_arg, reps);
    }

    tpc_gmw_circuit_free(&eq_circ);
    tpc_gmw_circuit_free(&w_circ);
    tpc_gmw_circuit_free(&z_circ);
    return rc != 0 ? 1 : 0;
}
