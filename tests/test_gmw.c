/*
 * Malicious-secure two-party GMW evaluator tests:
 *   1. Functional correctness on 4,096 parallel random instances of
 *      flag_23, subq_23, and ML-DSA-44 decompose_u against FIPS 204
 *      arithmetic, plus z_coeff (exercising joint-random inputs and P0,
 *      both, and secret outputs) and P1-private outputs.
 *   2. Cheating tests: flipping a d share, an e share, a "both" output
 *      share, a P0-private output share, a P1-private output share, or a
 *      MAC bit causes the batched MAC check to abort with no output
 *      released.
 *   3. Byte counter checks: online GMW AND traffic equals 4 bits per AND
 *      (both directions) plus amortised check overhead.
 */

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bool/gmw.h"
#include "params.h"
#include "prg.h"
#include "tinyot_pair.h"

#define TEST_N_INST 4096U

static int failures = 0;

#define CHECK(cond, ...)                  \
    do {                                  \
        if (!(cond)) {                    \
            printf("FAIL: " __VA_ARGS__); \
            printf("\n");                 \
            failures++;                   \
        }                                 \
    } while (0)

/* Resolve a netlist path relative to repo root or build/ subdirectory. */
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

static void unpack_u32_bits(uint32_t v, uint32_t width, uint8_t *dst)
{
    uint32_t b;
    for (b = 0U; b < width; b++) {
        dst[b] = (uint8_t)((v >> b) & 1U);
    }
}

static uint32_t pack_u32_bits(const uint8_t *src, uint32_t width)
{
    uint32_t v = 0U;
    uint32_t b;
    for (b = 0U; b < width; b++) {
        v |= ((uint32_t)(src[b] & 1U)) << b;
    }
    return v;
}

static uint32_t pack_secret_u32(const tpc_abits_t *a0,
                                const tpc_abits_t *a1, size_t off,
                                uint32_t width)
{
    uint32_t v = 0U;
    uint32_t b;
    for (b = 0U; b < width; b++) {
        const uint8_t bit = (uint8_t)(a0->bit[off + b] ^ a1->bit[off + b]);
        v |= ((uint32_t)(bit & 1U)) << b;
    }
    return v;
}

static size_t mac_errors(const tpc_abits_t *x0, const tpc_abits_t *x1,
                         const tpc_gf128_t *d0, const tpc_gf128_t *d1)
{
    size_t bad = 0U;
    size_t i;
    if (x0->n != x1->n) {
        return 1U;
    }
    for (i = 0U; i < x0->n; i++) {
        const uint64_t m0 = x0->bit[i] ? ~(uint64_t)0 : 0ULL;
        const uint64_t m1 = x1->bit[i] ? ~(uint64_t)0 : 0ULL;
        int ok = 1;
        ok &= x0->mac[i].w[0] == (x1->key[i].w[0] ^ (m0 & d1->w[0]));
        ok &= x0->mac[i].w[1] == (x1->key[i].w[1] ^ (m0 & d1->w[1]));
        ok &= x1->mac[i].w[0] == (x0->key[i].w[0] ^ (m1 & d0->w[0]));
        ok &= x1->mac[i].w[1] == (x0->key[i].w[1] ^ (m1 & d0->w[1]));
        bad += (size_t)!ok;
    }
    return bad;
}

/* FIPS 204 Algorithm 36 Decompose(w, gamma2) -> (w1, u = gamma2 - w0). */
static void ref_decompose_u(uint32_t w, uint32_t gamma2, uint32_t *w1_out,
                            uint32_t *u_out)
{
    const uint32_t two_g2 = 2U * gamma2;
    int32_t r0 = (int32_t)(w % two_g2);
    int32_t w0;
    uint32_t w1;
    if (r0 > (int32_t)gamma2) {
        r0 -= (int32_t)two_g2;
    }
    if ((int64_t)w - (int64_t)r0 == (int64_t)(TPC_Q - 1)) {
        w1 = 0U;
        w0 = r0 - 1;
    } else {
        w1 = (uint32_t)(((int64_t)w - (int64_t)r0) / (int64_t)two_g2);
        w0 = r0;
    }
    *w1_out = w1;
    *u_out = (uint32_t)((int32_t)gamma2 - w0);
}

typedef struct {
    const tpc_gmw_circuit_t *circ;
    size_t n_inst;
    unsigned sec;
    const uint8_t *in_priv;
    int want_secret;
    int want_jr;
    tpc_gmw_fault_t fault;
    size_t fault_index;
    /* Outputs */
    tpc_gf128_t delta;
    tpc_gmw_stats_t stats;
    uint8_t *out_both;
    uint8_t *out_priv;
    tpc_abits_t out_secret;
    tpc_abits_t out_jr;
    int rc;
} eval_arg_t;

static int party_eval_main(int party, tpc_net_t *net, void *arg)
{
    eval_arg_t *a = (eval_arg_t *)arg;
    tpc_tinyot_t *tot = tpc_tinyot_new(party, net);
    tpc_gmw_t gmw;
    tpc_gmw_job_t job;
    const tpc_gmw_out_recv_t own_recv =
        party == 0 ? TPC_GMW_OUT_P0 : TPC_GMW_OUT_P1;
    const size_t nb =
        (size_t)tpc_gmw_circuit_out_bits(a->circ, TPC_GMW_OUT_BOTH) *
        a->n_inst;
    const size_t np =
        (size_t)tpc_gmw_circuit_out_bits(a->circ, own_recv) * a->n_inst;

    if (tot == NULL) {
        a->rc = -1;
        return -1;
    }
    tpc_tinyot_delta(tot, &a->delta);
    if (tpc_gmw_init(&gmw, party, net, tot, a->sec) != 0) {
        tpc_tinyot_free(tot);
        a->rc = -1;
        return -1;
    }
    if (a->fault != TPC_GMW_FAULT_NONE) {
        tpc_gmw_inject_fault(&gmw, a->fault, a->fault_index);
    }

    if (nb > 0U) {
        a->out_both = (uint8_t *)malloc(nb);
        if (a->out_both != NULL) {
            memset(a->out_both, 0xA5, nb);
        }
    }
    if (np > 0U) {
        a->out_priv = (uint8_t *)malloc(np);
        if (a->out_priv != NULL) {
            memset(a->out_priv, 0xA5, np);
        }
    }

    memset(&job, 0, sizeof(job));
    job.circuit = a->circ;
    job.n_inst = a->n_inst;
    job.in_priv = a->in_priv;
    job.out_both = a->out_both;
    job.out_priv = a->out_priv;
    job.out_secret = a->want_secret ? &a->out_secret : NULL;
    job.out_jr = a->want_jr ? &a->out_jr : NULL;

    a->rc = tpc_gmw_eval(&gmw, &job, NULL);
    a->stats = gmw.stats;
    tpc_tinyot_free(tot);
    return a->rc;
}

static void eval_arg_free(eval_arg_t *a)
{
    free(a->out_both);
    free(a->out_priv);
    tpc_abits_release(&a->out_secret);
    tpc_abits_release(&a->out_jr);
    memset(a, 0, sizeof(*a));
}

static void report_and_check_bytes(const char *label,
                                   const eval_arg_t a[2],
                                   uint32_t expected_depth,
                                   int check_tight_total)
{
    const uint64_t ands = a[0].stats.and_gates;
    const uint64_t and_bytes = a[0].stats.and_sent + a[1].stats.and_sent;
    const uint64_t chk_bytes =
        a[0].stats.check_sent + a[1].stats.check_sent;
    const uint64_t in_bytes =
        a[0].stats.input_sent + a[1].stats.input_sent;
    const uint64_t out_bytes =
        a[0].stats.output_sent + a[1].stats.output_sent;
    const double and_bpa = 8.0 * (double)and_bytes / (double)ands;
    const double and_chk_bpa =
        8.0 * (double)(and_bytes + chk_bytes) / (double)ands;

    printf(
        "  [%s] %llu ANDs in %llu rounds: AND=%.4f b/AND, "
        "AND+check=%.4f b/AND (in=%llu B, and=%llu B, out=%llu B, "
        "check=%llu B)\n",
        label, (unsigned long long)ands,
        (unsigned long long)a[0].stats.and_rounds, and_bpa, and_chk_bpa,
        (unsigned long long)in_bytes, (unsigned long long)and_bytes,
        (unsigned long long)out_bytes, (unsigned long long)chk_bytes);

    CHECK(a[0].stats.and_rounds == (uint64_t)expected_depth,
          "%s: expected %u AND rounds, got %llu", label, expected_depth,
          (unsigned long long)a[0].stats.and_rounds);
    CHECK(fabs(and_bpa - 4.0) < 0.01,
          "%s: AND traffic %.4f bits/AND != 4.0", label, and_bpa);
    if (check_tight_total) {
        CHECK(and_chk_bpa >= 4.0 && and_chk_bpa < 4.05,
              "%s: AND+check traffic %.4f bits/AND out of [4.0, 4.05)",
              label, and_chk_bpa);
    }
}

/* -------------------------------------------------------------------------
 * Functional tests (4,096 parallel instances)
 * -------------------------------------------------------------------------
 */

static void test_flag_4096(void)
{
    tpc_gmw_circuit_t circ;
    tpc_prg_t prg;
    uint8_t seed[TPC_PRG_SEED_BYTES] = {0x11, 0x22, 0x33, 0x44};
    uint32_t *xs = NULL;
    uint8_t *in_p1 = NULL;
    eval_arg_t a[2];
    int rc[2];
    size_t i;
    size_t bad = 0U;
    size_t flagged = 0U;

    printf("test_flag_4096:\n");
    if (load_circ("shared/flag_23.bristol", "shared/flag_23.meta.json",
                  &circ) != 0) {
        CHECK(0, "could not load flag_23 netlist");
        return;
    }

    xs = (uint32_t *)malloc(TEST_N_INST * sizeof(uint32_t));
    in_p1 = (uint8_t *)malloc(TEST_N_INST * 23U);
    tpc_prg_init(&prg, seed, 1ULL);
    {
        const uint32_t edge[] = {0U,
                                 1U,
                                 TPC_Q_U32 - 2U,
                                 TPC_Q_U32 - 1U,
                                 TPC_Q_U32,
                                 TPC_Q_U32 + 1U,
                                 (1U << 23) - 2U,
                                 (1U << 23) - 1U};
        const size_t n_edge = sizeof(edge) / sizeof(edge[0]);
        for (i = 0U; i < TEST_N_INST; i++) {
            uint32_t x;
            if (i < n_edge) {
                x = edge[i];
            } else if (i % 4U == 0U) {
                /* Oversample [q, 2^23) so many flags trigger. */
                x = TPC_Q_U32 +
                    (tpc_prg_u32(&prg) % ((1U << 23) - TPC_Q_U32));
            } else {
                x = tpc_prg_u32(&prg) & ((1U << 23) - 1U);
            }
            xs[i] = x;
            unpack_u32_bits(x, 23U, in_p1 + i * 23U);
        }
    }
    tpc_prg_release(&prg);

    memset(a, 0, sizeof(a));
    for (i = 0U; i < 2U; i++) {
        a[i].circ = &circ;
        a[i].n_inst = TEST_N_INST;
        a[i].sec = 40U;
        a[i].in_priv = i == 1U ? in_p1 : NULL;
    }
    CHECK(tinyot_run_pair(party_eval_main, &a[0], &a[1], rc) == 0,
          "flag_23 pair launch");
    CHECK(a[0].rc == 0 && a[1].rc == 0, "flag_23 eval failed (%d, %d)",
          a[0].rc, a[1].rc);
    if (a[0].rc == 0 && a[1].rc == 0) {
        for (i = 0U; i < TEST_N_INST; i++) {
            const uint8_t expect = xs[i] >= TPC_Q_U32 ? 1U : 0U;
            if (a[0].out_both[i] != expect || a[1].out_both[i] != expect) {
                bad++;
            }
            flagged += expect;
        }
        CHECK(bad == 0U, "flag_23 mismatches: %zu / %u", bad, TEST_N_INST);
        printf("  verified %u instances (%zu flagged)\n", TEST_N_INST,
               flagged);
        report_and_check_bytes("flag_23 x 4096", a, circ.and_depth, 1);
    }

    eval_arg_free(&a[0]);
    eval_arg_free(&a[1]);
    free(in_p1);
    free(xs);
    tpc_gmw_circuit_free(&circ);
}

static void test_subq_4096(void)
{
    tpc_gmw_circuit_t circ;
    tpc_prg_t prg;
    uint8_t seed[TPC_PRG_SEED_BYTES] = {0x55, 0x66, 0x77, 0x88};
    uint32_t *x0 = NULL;
    uint32_t *x1 = NULL;
    uint8_t *in0 = NULL;
    uint8_t *in1 = NULL;
    eval_arg_t a[2];
    int rc[2];
    size_t i;
    size_t bad = 0U;

    printf("test_subq_4096:\n");
    if (load_circ("shared/subq_23.bristol", "shared/subq_23.meta.json",
                  &circ) != 0) {
        CHECK(0, "could not load subq_23 netlist");
        return;
    }

    x0 = (uint32_t *)malloc(TEST_N_INST * sizeof(uint32_t));
    x1 = (uint32_t *)malloc(TEST_N_INST * sizeof(uint32_t));
    in0 = (uint8_t *)malloc(TEST_N_INST * 23U);
    in1 = (uint8_t *)malloc(TEST_N_INST * 23U);
    tpc_prg_init(&prg, seed, 2ULL);
    {
        const uint32_t edge[][2] = {{0U, 0U},
                                    {0U, 1U},
                                    {1U, 0U},
                                    {0U, TPC_Q_U32 - 1U},
                                    {TPC_Q_U32 - 1U, 0U},
                                    {TPC_Q_U32 - 1U, TPC_Q_U32 - 1U},
                                    {12345U, 12345U},
                                    {12345U, 12346U}};
        const size_t n_edge = sizeof(edge) / sizeof(edge[0]);
        for (i = 0U; i < TEST_N_INST; i++) {
            if (i < n_edge) {
                x0[i] = edge[i][0];
                x1[i] = edge[i][1];
            } else {
                x0[i] = (uint32_t)tpc_prg_mod_q(&prg);
                x1[i] = (uint32_t)tpc_prg_mod_q(&prg);
            }
            unpack_u32_bits(x0[i], 23U, in0 + i * 23U);
            unpack_u32_bits(x1[i], 23U, in1 + i * 23U);
        }
    }
    tpc_prg_release(&prg);

    memset(a, 0, sizeof(a));
    for (i = 0U; i < 2U; i++) {
        a[i].circ = &circ;
        a[i].n_inst = TEST_N_INST;
        a[i].sec = 40U;
        a[i].in_priv = i == 0U ? in0 : in1;
        a[i].want_secret = 1;
    }
    CHECK(tinyot_run_pair(party_eval_main, &a[0], &a[1], rc) == 0,
          "subq_23 pair launch");
    CHECK(a[0].rc == 0 && a[1].rc == 0, "subq_23 eval failed (%d, %d)",
          a[0].rc, a[1].rc);
    if (a[0].rc == 0 && a[1].rc == 0) {
        const size_t merr = mac_errors(&a[0].out_secret, &a[1].out_secret,
                                       &a[0].delta, &a[1].delta);
        CHECK(merr == 0U, "subq_23 output MAC errors: %zu", merr);
        for (i = 0U; i < TEST_N_INST; i++) {
            const uint32_t expect = x0[i] >= x1[i]
                                        ? (x0[i] - x1[i])
                                        : (x0[i] + TPC_Q_U32 - x1[i]);
            const uint32_t got = pack_secret_u32(
                &a[0].out_secret, &a[1].out_secret, i * 23U, 23U);
            if (got != expect) {
                bad++;
            }
        }
        CHECK(bad == 0U, "subq_23 mismatches: %zu / %u", bad, TEST_N_INST);
        printf("  verified %u instances and %zu output MACs\n",
               TEST_N_INST, a[0].out_secret.n);
        report_and_check_bytes("subq_23 x 4096", a, circ.and_depth, 1);
    }

    eval_arg_free(&a[0]);
    eval_arg_free(&a[1]);
    free(in1);
    free(in0);
    free(x1);
    free(x0);
    tpc_gmw_circuit_free(&circ);
}

static void test_decompose_4096(void)
{
    tpc_gmw_circuit_t circ;
    tpc_prg_t prg;
    uint8_t seed[TPC_PRG_SEED_BYTES] = {0x99, 0xAA, 0xBB, 0xCC};
    uint32_t *ws = NULL;
    uint8_t *in0 = NULL;
    eval_arg_t a[2];
    int rc[2];
    size_t i;
    size_t bad = 0U;

    printf("test_decompose_4096:\n");
    if (load_circ("mldsa44/decompose_u.bristol",
                  "mldsa44/decompose_u.meta.json", &circ) != 0) {
        CHECK(0, "could not load mldsa44/decompose_u netlist");
        return;
    }

    ws = (uint32_t *)malloc(TEST_N_INST * sizeof(uint32_t));
    in0 = (uint8_t *)malloc(TEST_N_INST * 23U);
    tpc_prg_init(&prg, seed, 3ULL);
    {
        const uint32_t g2 = (uint32_t)TPC_44_GAMMA2;
        const uint32_t edge[] = {0U,
                                 1U,
                                 g2 - 1U,
                                 g2,
                                 g2 + 1U,
                                 2U * g2 - 1U,
                                 2U * g2,
                                 2U * g2 + 1U,
                                 TPC_Q_U32 - g2 - 1U,
                                 TPC_Q_U32 - g2,
                                 TPC_Q_U32 - g2 + 1U,
                                 TPC_Q_U32 - 2U,
                                 TPC_Q_U32 - 1U};
        const size_t n_edge = sizeof(edge) / sizeof(edge[0]);
        for (i = 0U; i < TEST_N_INST; i++) {
            if (i < n_edge) {
                ws[i] = edge[i];
            } else {
                ws[i] = (uint32_t)tpc_prg_mod_q(&prg);
            }
            unpack_u32_bits(ws[i], 23U, in0 + i * 23U);
        }
    }
    tpc_prg_release(&prg);

    memset(a, 0, sizeof(a));
    for (i = 0U; i < 2U; i++) {
        a[i].circ = &circ;
        a[i].n_inst = TEST_N_INST;
        a[i].sec = 40U;
        a[i].in_priv = i == 0U ? in0 : NULL;
        a[i].want_secret = 1;
    }
    CHECK(tinyot_run_pair(party_eval_main, &a[0], &a[1], rc) == 0,
          "decompose_u pair launch");
    CHECK(a[0].rc == 0 && a[1].rc == 0, "decompose_u eval failed (%d, %d)",
          a[0].rc, a[1].rc);
    if (a[0].rc == 0 && a[1].rc == 0) {
        const size_t merr = mac_errors(&a[0].out_secret, &a[1].out_secret,
                                       &a[0].delta, &a[1].delta);
        CHECK(merr == 0U, "decompose_u output MAC errors: %zu", merr);
        for (i = 0U; i < TEST_N_INST; i++) {
            uint32_t ew1 = 0U;
            uint32_t eu = 0U;
            const uint32_t gw1 = pack_secret_u32(
                &a[0].out_secret, &a[1].out_secret, i * 24U, 6U);
            const uint32_t gu = pack_secret_u32(
                &a[0].out_secret, &a[1].out_secret, i * 24U + 6U, 18U);
            ref_decompose_u(ws[i], (uint32_t)TPC_44_GAMMA2, &ew1, &eu);
            if (gw1 != ew1 || gu != eu) {
                bad++;
            }
        }
        CHECK(bad == 0U, "decompose_u mismatches: %zu / %u", bad,
              TEST_N_INST);
        printf("  verified %u instances and %zu output MACs\n",
               TEST_N_INST, a[0].out_secret.n);
        report_and_check_bytes("decompose_u x 4096", a, circ.and_depth, 1);
    }

    eval_arg_free(&a[0]);
    eval_arg_free(&a[1]);
    free(in0);
    free(ws);
    tpc_gmw_circuit_free(&circ);
}

/*
 * Verify all port types together on mldsa44/z_coeff:
 *   inputs: ubar (joint-random), R (P1), r0 (P0), r1 (P1)
 *   outputs: flag_R (both), y0 (P0), K/E/T_hi/T_lo (secret)
 */
static void test_z_coeff_ports(void)
{
    const size_t n_inst = 256U;
    tpc_gmw_circuit_t circ;
    tpc_prg_t prg;
    uint8_t seed[TPC_PRG_SEED_BYTES] = {0x42, 0x43, 0x44, 0x45};
    uint32_t *rs = NULL;
    uint8_t *in0 = NULL;
    uint8_t *in1 = NULL;
    eval_arg_t a[2];
    int rc[2];
    size_t i;
    size_t bad = 0U;

    printf("test_z_coeff_ports:\n");
    if (load_circ("mldsa44/z_coeff.bristol", "mldsa44/z_coeff.meta.json",
                  &circ) != 0) {
        CHECK(0, "could not load mldsa44/z_coeff netlist");
        return;
    }

    rs = (uint32_t *)malloc(n_inst * sizeof(uint32_t));
    in0 = (uint8_t *)malloc(n_inst * 9U);
    in1 = (uint8_t *)malloc(n_inst * 32U);
    tpc_prg_init(&prg, seed, 4ULL);
    for (i = 0U; i < n_inst; i++) {
        const uint32_t r = (i % 16U == 0U) ? (TPC_Q_U32 + (uint32_t)i)
                                           : (uint32_t)tpc_prg_mod_q(&prg);
        const uint32_t r0 = tpc_prg_u32(&prg) & 0x1ffU;
        const uint32_t r1 = tpc_prg_u32(&prg) & 0x1ffU;
        rs[i] = r;
        unpack_u32_bits(r0, 9U, in0 + i * 9U);
        unpack_u32_bits(r, 23U, in1 + i * 32U);
        unpack_u32_bits(r1, 9U, in1 + i * 32U + 23U);
    }
    tpc_prg_release(&prg);

    memset(a, 0, sizeof(a));
    for (i = 0U; i < 2U; i++) {
        a[i].circ = &circ;
        a[i].n_inst = n_inst;
        a[i].sec = 40U;
        a[i].in_priv = i == 0U ? in0 : in1;
        a[i].want_secret = 1;
        a[i].want_jr = 1;
    }
    CHECK(tinyot_run_pair(party_eval_main, &a[0], &a[1], rc) == 0,
          "z_coeff pair launch");
    CHECK(a[0].rc == 0 && a[1].rc == 0, "z_coeff eval failed (%d, %d)",
          a[0].rc, a[1].rc);
    if (a[0].rc == 0 && a[1].rc == 0) {
        CHECK(mac_errors(&a[0].out_secret, &a[1].out_secret, &a[0].delta,
                         &a[1].delta) == 0U,
              "z_coeff secret output MAC errors");
        CHECK(mac_errors(&a[0].out_jr, &a[1].out_jr, &a[0].delta,
                         &a[1].delta) == 0U,
              "z_coeff joint-random input MAC errors");
        CHECK(a[1].out_priv == NULL, "P1 should have no private outputs");
        for (i = 0U; i < n_inst; i++) {
            const uint8_t eflag = rs[i] >= TPC_Q_U32 ? 1U : 0U;
            const uint32_t ubar =
                pack_secret_u32(&a[0].out_jr, &a[1].out_jr, i * 18U, 18U);
            const uint32_t y0 =
                pack_u32_bits(a[0].out_priv + i * 23U, 23U);
            if (a[0].out_both[i] != eflag || a[1].out_both[i] != eflag) {
                bad++;
            }
            if (!eflag) {
                const uint32_t ey0 = ubar >= rs[i]
                                         ? (ubar - rs[i])
                                         : (ubar + TPC_Q_U32 - rs[i]);
                if (y0 != ey0) {
                    bad++;
                }
            }
        }
        CHECK(bad == 0U, "z_coeff mismatches: %zu", bad);
        printf(
            "  verified %zu z_coeff instances (joint-random, P0, both, "
            "secret)\n",
            n_inst);
    }

    eval_arg_free(&a[0]);
    eval_arg_free(&a[1]);
    free(in1);
    free(in0);
    free(rs);
    tpc_gmw_circuit_free(&circ);
}

/* -------------------------------------------------------------------------
 * Cheating tests (MAC check must abort and release no outputs)
 * -------------------------------------------------------------------------
 */

static int all_zero(const uint8_t *buf, size_t n)
{
    size_t i;
    for (i = 0U; i < n; i++) {
        if (buf[i] != 0U) {
            return 0;
        }
    }
    return 1;
}

static void run_cheat_case(const char *bristol_rel, const char *meta_rel,
                           int override_out_p1, int cheater,
                           tpc_gmw_fault_t fault, size_t fault_index,
                           const char *desc)
{
    const size_t n_inst = 64U;
    tpc_gmw_circuit_t circ;
    uint8_t *in0 = NULL;
    uint8_t *in1 = NULL;
    size_t n_in0;
    size_t n_in1;
    eval_arg_t a[2];
    int rc[2];
    size_t i;

    if (load_circ(bristol_rel, meta_rel, &circ) != 0) {
        CHECK(0, "cheat test load failed (%s)", desc);
        return;
    }
    if (override_out_p1) {
        (void)tpc_gmw_circuit_set_output_receiver(&circ, 0U,
                                                  TPC_GMW_OUT_P1);
    }

    n_in0 = (size_t)tpc_gmw_circuit_in_bits(&circ, TPC_GMW_IN_P0) * n_inst;
    n_in1 = (size_t)tpc_gmw_circuit_in_bits(&circ, TPC_GMW_IN_P1) * n_inst;
    if (n_in0 > 0U) {
        in0 = (uint8_t *)calloc(n_in0, 1U);
        in0[0] = 1U;
    }
    if (n_in1 > 0U) {
        in1 = (uint8_t *)calloc(n_in1, 1U);
        in1[0] = 1U;
    }

    memset(a, 0, sizeof(a));
    for (i = 0U; i < 2U; i++) {
        a[i].circ = &circ;
        a[i].n_inst = n_inst;
        a[i].sec = 40U;
        a[i].in_priv = i == 0U ? in0 : in1;
        a[i].want_secret = 1;
        if ((int)i == cheater) {
            a[i].fault = fault;
            a[i].fault_index = fault_index;
        }
    }

    CHECK(tinyot_run_pair(party_eval_main, &a[0], &a[1], rc) == 0,
          "%s: pair launch failed", desc);
    {
        const int honest = 1 - cheater;
        const tpc_gmw_out_recv_t h_recv =
            honest == 0 ? TPC_GMW_OUT_P0 : TPC_GMW_OUT_P1;
        const size_t h_both =
            (size_t)tpc_gmw_circuit_out_bits(&circ, TPC_GMW_OUT_BOTH) *
            n_inst;
        const size_t h_priv =
            (size_t)tpc_gmw_circuit_out_bits(&circ, h_recv) * n_inst;

        CHECK(a[honest].rc != 0,
              "%s: honest party P%d did not abort (rc %d, %d)", desc,
              honest, a[0].rc, a[1].rc);
        if (h_both > 0U && a[honest].out_both != NULL) {
            CHECK(all_zero(a[honest].out_both, h_both),
                  "%s: honest out_both not zeroed on abort", desc);
        }
        if (h_priv > 0U && a[honest].out_priv != NULL) {
            CHECK(all_zero(a[honest].out_priv, h_priv),
                  "%s: honest out_priv not zeroed on abort", desc);
        }
        CHECK(a[honest].out_secret.n == 0U,
              "%s: honest out_secret released on abort", desc);
        printf("  cheater P%d, %s: aborted (rc %d, %d)\n", cheater, desc,
               a[0].rc, a[1].rc);
    }

    eval_arg_free(&a[0]);
    eval_arg_free(&a[1]);
    free(in1);
    free(in0);
    tpc_gmw_circuit_free(&circ);
}

static void test_cheating(void)
{
    printf("test_cheating:\n");
    run_cheat_case("shared/subq_23.bristol", "shared/subq_23.meta.json", 0,
                   0, TPC_GMW_FAULT_AND_D, 17U, "flipped AND d share");
    run_cheat_case("shared/subq_23.bristol", "shared/subq_23.meta.json", 0,
                   1, TPC_GMW_FAULT_AND_D, 513U, "flipped AND d share");
    run_cheat_case("shared/subq_23.bristol", "shared/subq_23.meta.json", 0,
                   0, TPC_GMW_FAULT_AND_E, 99U, "flipped AND e share");
    run_cheat_case("shared/subq_23.bristol", "shared/subq_23.meta.json", 0,
                   1, TPC_GMW_FAULT_AND_E, 1024U, "flipped AND e share");
    run_cheat_case("shared/flag_23.bristol", "shared/flag_23.meta.json", 0,
                   0, TPC_GMW_FAULT_OUT_BOTH, 5U,
                   "flipped both-output share");
    run_cheat_case("shared/flag_23.bristol", "shared/flag_23.meta.json", 0,
                   1, TPC_GMW_FAULT_OUT_BOTH, 33U,
                   "flipped both-output share");
    run_cheat_case("mldsa44/z_coeff.bristol", "mldsa44/z_coeff.meta.json",
                   0, 1, TPC_GMW_FAULT_OUT_PRIV, 77U,
                   "flipped P0-private output share");
    run_cheat_case("shared/subq_23.bristol", "shared/subq_23.meta.json", 1,
                   0, TPC_GMW_FAULT_OUT_PRIV, 19U,
                   "flipped P1-private output share");
    run_cheat_case("shared/subq_23.bristol", "shared/subq_23.meta.json", 0,
                   1, TPC_GMW_FAULT_AND_MAC, 23U, "flipped AND MAC bit");
    run_cheat_case("shared/flag_23.bristol", "shared/flag_23.meta.json", 0,
                   0, TPC_GMW_FAULT_OUT_MAC, 3U,
                   "flipped both-output MAC");
    run_cheat_case("shared/subq_23.bristol", "shared/subq_23.meta.json", 1,
                   0, TPC_GMW_FAULT_OUT_MAC, 11U,
                   "flipped P1-private output MAC");
}

int main(void)
{
    test_flag_4096();
    test_subq_4096();
    test_decompose_4096();
    test_z_coeff_ports();
    test_cheating();

    if (failures != 0) {
        printf("test_gmw: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_gmw: all checks passed\n");
    return 0;
}
