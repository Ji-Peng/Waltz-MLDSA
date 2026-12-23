/*
 * Unit and semantic tests of the preprocessing:
 *   (1) F68 and F128 multiplication against a bit-serial reference;
 *   (2) the [27, 16, 6] generator matrix: rank 16, minimum distance 6,
 *       324 words of weight 6;
 *   (3) for one attempt prepared by the two-party protocol, at every
 * level: every table string pair satisfies sigma^0[x] xor sigma^1[x] = (K
 * xor [x < alpha mod D]) Delta* for the circuit values alpha, K of the
 * gate (all G D entries); every commitment (mask and key shares, every
 * repetition) satisfies K_t = M_t + x Lambda_t over GR(2^n, 8).
 *
 * Usage: test_offline_units [levels: 44 65 87 ...]
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "offline/gf.h"
#include "offline/internal.h"
#include "offline_pair.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            return 1;                                                 \
        }                                                             \
    } while (0)

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t rnd64(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

/* Bit-serial multiplication modulo x^deg + (low terms in poly). */
static tpc_gf_t ref_mul(tpc_gf_t a, tpc_gf_t b, unsigned int deg,
                        tpc_gf_t poly)
{
    tpc_gf_t r = {0U, 0U};
    unsigned int i;
    for (i = deg; i-- > 0U;) {
        /* r = r * x */
        uint64_t top =
            (deg == 128U) ? (r.hi >> 63) : ((r.hi >> (deg - 65U)) & 1U);
        r.hi = (r.hi << 1) | (r.lo >> 63);
        r.lo <<= 1;
        if (deg < 128U) {
            r.hi &= (1ULL << (deg - 64U)) - 1U;
        }
        if (top) {
            r.lo ^= poly.lo;
            r.hi ^= poly.hi;
        }
        if ((i < 64U ? (b.lo >> i) : (b.hi >> (i - 64U))) & 1U) {
            r.lo ^= a.lo;
            r.hi ^= a.hi;
        }
    }
    return r;
}

static int test_fields(void)
{
    const tpc_gf_t p68 = {(1ULL << 9) | 1U, 0U};
    const tpc_gf_t p128 = {0x87U, 0U};
    int k;
    for (k = 0; k < 20000; k++) {
        tpc_gf_t a = {rnd64(), rnd64() & TPC_F68_HI_MASK};
        tpc_gf_t b = {rnd64(), rnd64() & TPC_F68_HI_MASK};
        tpc_gf_t r = tpc_f68_mul(a, b);
        tpc_gf_t e = ref_mul(a, b, 68U, p68);
        tpc_gf_t c = {rnd64(), rnd64()};
        tpc_gf_t d = {rnd64(), rnd64()};
        tpc_gf_t r2 = tpc_f128_mul(c, d);
        tpc_gf_t e2 = ref_mul(c, d, 128U, p128);
        tpc_gf_t rma = tpc_f128_mul_add(a, b, c, d);
        tpc_gf_t eab = ref_mul(a, b, 128U, p128);
        tpc_gf_t ema = {eab.lo ^ e2.lo, eab.hi ^ e2.hi};
        CHECK(r.lo == e.lo && r.hi == e.hi, "F68 multiplication");
        CHECK(r2.lo == e2.lo && r2.hi == e2.hi, "F128 multiplication");
        CHECK(rma.lo == ema.lo && rma.hi == ema.hi, "F128 mul_add");
    }
    {
        static const size_t lens[] = {0U,  1U,  7U,  8U,  9U,
                                      15U, 16U, 17U, 33U, 65U};
        tpc_gf_t vec[65];
        tpc_gf_t r = {rnd64(), rnd64()};
        size_t li;
        size_t i;
        for (i = 0U; i < 65U; i++) {
            vec[i].lo = rnd64();
            vec[i].hi = rnd64();
        }
        for (li = 0U; li < sizeof(lens) / sizeof(lens[0]); li++) {
            tpc_gf_t got = tpc_f128_horner(vec, lens[li], r);
            tpc_gf_t exp = {0U, 0U};
            size_t g;
            for (g = lens[li]; g-- > 0U;) {
                tpc_gf_t s = {exp.lo ^ vec[g].lo, exp.hi ^ vec[g].hi};
                exp = ref_mul(s, r, 128U, p128);
            }
            CHECK(got.lo == exp.lo && got.hi == exp.hi, "F128 Horner");
        }
    }
    printf(
        "F68 and F128 multiplication, mul_add, and Horner: match the "
        "bit-serial reference\n");
    return 0;
}

static int test_code(void)
{
    static const uint32_t rows[16] = {
        0x00009bbU, 0x0001acdU, 0x0003c21U, 0x00071f9U,
        0x000ea49U, 0x001dd29U, 0x003b3e9U, 0x0076e69U,
        0x00ed569U, 0x01da369U, 0x03b4f69U, 0x0769769U,
        0x0ed2769U, 0x1da4769U, 0x3b48769U, 0x7690769U};
    unsigned int g;
    unsigned int dmin = 99U;
    unsigned int a6 = 0U;
    for (g = 1U; g < (1U << 16); g++) {
        uint32_t w = 0U;
        unsigned int k;
        unsigned int wt;
        for (k = 0U; k < 16U; k++) {
            if ((g >> k) & 1U) {
                w ^= rows[k];
            }
        }
        CHECK(w != 0U, "rank below 16");
        wt = (unsigned int)__builtin_popcount(w);
        if (wt < dmin) {
            dmin = wt;
        }
        a6 += (wt == 6U);
    }
    CHECK(dmin == 6U && a6 == 324U, "code distance");
    printf(
        "[27,16] code: rank 16, minimum distance %u, %u words of "
        "weight 6\n",
        dmin, a6);
    return 0;
}

static int check_commit(const tpc_params_t *p, const uint16_t *x,
                        const uint16_t *mac, const uint16_t *key,
                        const uint8_t *lam, size_t m)
{
    uint16_t nm = (uint16_t)((1U << p->n) - 1U);
    size_t t;
    size_t j;
    unsigned int i;
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        for (j = 0U; j < m; j++) {
            for (i = 0U; i < TPC_GR_DEG; i++) {
                size_t o = (t * m + j) * TPC_GR_DEG + i;
                uint16_t want =
                    (uint16_t)((mac[o] + x[j] * ((lam[t] >> i) & 1U)) &
                               nm);
                if (key[o] != want) {
                    return -1;
                }
            }
        }
    }
    return 0;
}

static int test_level(tpc_level_t lv)
{
    static pairing_t pr;
    tpc_off_opts_t opts;
    uint32_t *alpha;
    uint8_t *kb;
    uint32_t att;
    int rc[2];
    size_t G;
    size_t j;
    size_t x;
    tpc_block128_t ds;
    tpc_block128_t d0;
    tpc_block128_t d1;
    const tpc_attempt_data_t *a0;
    const tpc_attempt_data_t *a1;
    size_t bad = 0U;

    memset(&opts, 0, sizeof(opts));
    CHECK(pairing_open_ex(&pr, lv, &opts, 7U, (size_t)1 << 16) == 0,
          "pairing");
    G = pr.p->gates;
    CHECK(check_commit(pr.p, pr.P[0]->sn, pr.P[0]->sn_mac, pr.P[1]->sn_key,
                       pr.P[1]->lambda, G) == 0 &&
              check_commit(pr.p, pr.P[1]->sn, pr.P[1]->sn_mac,
                           pr.P[0]->sn_key, pr.P[0]->lambda, G) == 0,
          "key-share commitments");
    CHECK(pairing_inputs(&pr, 1U, NULL) == 0, "stand-in inputs");
    alpha = (uint32_t *)calloc(G, sizeof(uint32_t));
    kb = (uint8_t *)calloc(G, 1U);
    CHECK(alpha != NULL && kb != NULL, "alloc");
    for (j = 0U; j < G; j++) {
        unsigned int b;
        for (b = 0U; b + 1U < pr.p->n; b++) {
            size_t w = j * (pr.p->n - 1U) + b;
            alpha[j] |= (uint32_t)(pr.in[0][0].alpha.bit[w] ^
                                   pr.in[1][0].alpha.bit[w])
                        << b;
        }
        kb[j] =
            (uint8_t)(pr.in[0][0].kbit.bit[j] ^ pr.in[1][0].kbit.bit[j]);
    }
    CHECK(
        run_phase(&pr, phase_prepare, rc) == 0 && rc[0] == 0 && rc[1] == 0,
        "prepare");
    att = pr.atts[0][0];
    CHECK(pr.atts[1][0] == att, "attempt index");
    pairing_inputs_free(&pr);
    a0 = tpc_party_attempt(pr.P[0], att);
    a1 = tpc_party_attempt(pr.P[1], att);
    CHECK(a0 != NULL && a1 != NULL, "attempt recorded");
    CHECK(memcmp(&pr.P[0]->delta, &pr.P[0]->delta, 16U) == 0, "delta");
    d0 = pr.P[0]->delta;
    d1 = pr.P[1]->delta;
    ds = tpc_block128_xor(d0, d1);
    for (j = 0U; j < G; j++) {
        for (x = 0U; x < pr.p->D; x++) {
            unsigned int f = kb[j] ^ (x < alpha[j] ? 1U : 0U);
            tpc_block128_t s = tpc_block128_xor(
                a0->table[j * pr.p->D + x], a1->table[j * pr.p->D + x]);
            tpc_block128_t e = f ? ds : tpc_block128_zero();
            bad += !tpc_block128_eq(s, e);
        }
    }
    CHECK(bad == 0U, "table entries differ from F[x] Delta*");
    CHECK(check_commit(pr.p, a0->r, a0->r_mac, a1->r_key, pr.P[1]->lambda,
                       G) == 0 &&
              check_commit(pr.p, a1->r, a1->r_mac, a0->r_key,
                           pr.P[0]->lambda, G) == 0,
          "mask commitments");
    printf(
        "%s: %zu x %u table strings equal (K xor [x < alpha mod D]) "
        "Delta*; mask and key commitments satisfy K = M + x Lambda in "
        "all %u repetitions\n",
        pr.p->name, G, (unsigned)pr.p->D, TPC_MAC_REPS);
    free(alpha);
    free(kb);
    pairing_close(&pr);
    return 0;
}

static int test_retired_party_refused(void)
{
    static pairing_t pr;
    tpc_off_opts_t opts;
    tpc_off_attempt_in_t dummy_in;
    uint32_t att = 0U;
    uint8_t kseed[32];
    uint64_t sent;

    memset(&opts, 0, sizeof(opts));
    CHECK(pairing_open_ex(&pr, TPC_LEVEL_44, &opts, 9U, (size_t)1 << 16) ==
              0,
          "pairing");

    /* Retire P0 while offline session o[0] is still alive. */
    tpc_party_retire(pr.P[0]);
    CHECK(pr.P[0]->dead == 1 && !tpc_off_dead(pr.o[0]),
          "precondition: P0 dead, o0 alive");

    sent = pr.net[0].total_bytes_sent;
    CHECK(tpc_off_bind_party(pr.o[0], pr.P[0]) != 0,
          "bind_party accepted a retired party");
    CHECK(pr.P[0]->dead == 1, "bind_party resurrected a retired party");

    CHECK(tpc_off_commit_key(pr.o[0], pr.P[0], pr.sn[0]) != 0,
          "commit_key accepted a retired party");
    CHECK(pr.P[0]->dead == 1, "commit_key cleared P->dead");
    CHECK(pr.net[0].total_bytes_sent == sent,
          "commit_key sent bytes for a retired party");

    CHECK(tpc_off_keygen(pr.o[0], pr.P[0]) != 0,
          "keygen accepted a retired party");
    CHECK(pr.net[0].total_bytes_sent == sent,
          "keygen sent bytes for a retired party");

    memset(&dummy_in, 0, sizeof(dummy_in));
    CHECK(tpc_off_eval_group(pr.o[0], pr.P[0], 1U, &dummy_in) != 0,
          "eval_group accepted a retired party");
    CHECK(pr.net[0].total_bytes_sent == sent,
          "eval_group sent bytes for a retired party");

    CHECK(tpc_off_prepare_group(pr.o[0], pr.P[0], 1U, &att) != 0,
          "prepare_group accepted a retired party");
    CHECK(pr.net[0].total_bytes_sent == sent,
          "prepare_group sent bytes for a retired party");

    CHECK(tpc_off_prepare(pr.o[0], pr.P[0], 1U, &dummy_in, &att) != 0,
          "prepare accepted a retired party");
    CHECK(pr.P[0]->dead == 1, "prepare cleared P->dead");
    CHECK(pr.net[0].total_bytes_sent == sent,
          "prepare sent bytes for a retired party");

    memset(kseed, 0x55, sizeof(kseed));
    CHECK(tpc_dealer_keygen(pr.d, pr.P[0], pr.P[1], kseed, NULL) != 0,
          "dealer_keygen accepted a retired party");
    CHECK(pr.P[0]->dead == 1, "dealer_keygen resurrected a retired party");

    pairing_close(&pr);
    printf(
        "retired party refused by bind, commit_key, keygen, eval_group, "
        "prepare_group, prepare, and dealer_keygen with zero bytes "
        "sent\n");
    return 0;
}

static int test_offline_recv_timeout_retire(void)
{
    static pairing_t pr;
    tpc_off_opts_t opts;
    char tmpl[] = "/tmp/tpc_off_to_XXXXXX";
    char *dir = NULL;
    char state_path[512];
    uint32_t att0 = 0U;
    uint32_t att1 = 0U;
    int rc[2];
    uint64_t t0;
    uint64_t dt_ms;
    tpc_party_t *reopen = NULL;

    dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "mkdtemp");
    snprintf(state_path, sizeof(state_path), "%s/p0.state", dir);

    memset(&opts, 0, sizeof(opts));
    CHECK(pairing_open_ex(&pr, TPC_LEVEL_44, &opts, 11U,
                          (size_t)1 << 16) == 0,
          "pairing");
    CHECK(tpc_party_set_state_file(pr.P[0], state_path) == 0,
          "attach state file");

    /* Prepare one attempt so P0 holds unconsumed attempt material. */
    CHECK(pairing_prepare(&pr, 1U, &att0, NULL, rc) == 0 && rc[0] == 0 &&
              rc[1] == 0,
          "initial prepare");
    CHECK(tpc_party_attempt(pr.P[0], att0) != NULL, "att0 prepared");

    /* Set a short timeout on P0 and prepare without P1 responding. */
    CHECK(tpc_net_set_recv_timeout(&pr.net[0], 150U) == 0,
          "set offline recv timeout");
    CHECK(pairing_inputs(&pr, 1U, NULL) == 0, "second stand-in inputs");
    t0 = tpc_net_now_ns();
    rc[0] = tpc_off_prepare(pr.o[0], pr.P[0], 1U, pr.in[0], &att1);
    dt_ms = (tpc_net_now_ns() - t0) / 1000000ULL;
    CHECK(rc[0] != 0, "offline prepare did not abort on silent peer");
    CHECK(dt_ms >= 100ULL && dt_ms < 2000ULL,
          "offline timeout duration out of bounds");
    CHECK(tpc_off_dead(pr.o[0]) == 1, "offline context not marked dead");
    CHECK(pr.P[0]->dead == 1 && pr.P[0]->has_key == 0,
          "party not retired on offline timeout");
    CHECK(tpc_party_attempt(pr.P[0], att0) == NULL &&
              tpc_party_attempt_status(pr.P[0], att0) != TPC_ATT_PREPARED,
          "unconsumed attempt survived offline timeout retirement");

    pairing_inputs_free(&pr);
    pairing_close(&pr);

    reopen = tpc_party_new(tpc_params_get(TPC_LEVEL_44), 0U);
    CHECK(reopen != NULL, "alloc reopen");
    CHECK(tpc_party_set_state_file(reopen, state_path) == 0,
          "replay state file");
    CHECK(reopen->dead == 1, "offline timeout retirement not persisted");
    tpc_party_free(reopen);

    (void)unlink(state_path);
    (void)rmdir(dir);
    printf(
        "offline prepare timeout: P0 aborts in %llu ms, retires durably, "
        "erases unconsumed attempts\n",
        (unsigned long long)dt_ms);
    return 0;
}

/*
 * Lifetime limit of preparation groups in the two-party protocol: a group
 * is charged once (by the call that starts it), the last permitted group
 * is prepared, and the request after it is refused with zero bytes sent,
 * ends the context and retires the party durably.
 */
static int test_group_limit_retire(void)
{
    static pairing_t pr;
    tpc_off_opts_t opts;
    tpc_off_attempt_in_t dummy_in;
    char tmpl[] = "/tmp/tpc_off_grp_XXXXXX";
    char *dir = NULL;
    char state_path[512];
    uint32_t att0 = 0U;
    uint32_t att1 = 0U;
    int rc[2];
    uint64_t sent;
    tpc_party_t *reopen = NULL;

    dir = mkdtemp(tmpl);
    CHECK(dir != NULL, "mkdtemp");
    snprintf(state_path, sizeof(state_path), "%s/p0.state", dir);

    memset(&opts, 0, sizeof(opts));
    CHECK(pairing_open_ex(&pr, TPC_LEVEL_44, &opts, 13U,
                          (size_t)1 << 16) == 0,
          "pairing");
    CHECK(tpc_party_set_state_file(pr.P[0], state_path) == 0,
          "attach state file");
    CHECK(pr.P[0]->prep_groups == 0U && pr.P[1]->prep_groups == 0U &&
              pr.o[0]->grp == 0U && pr.o[1]->grp == 0U,
          "setup and key commitments charged a group");

    /* P0 has one group left and starts it here: charged in the context,
     * the party record and the state log. On P1 the circuits of the group
     * count as evaluated (and charged), so completing it charges nothing.
     */
    pr.P[0]->prep_groups = TPC_MAX_PREP_GROUPS - 1U;
    pr.o[1]->grp_open = 1U;
    CHECK(pairing_prepare(&pr, 1U, &att0, NULL, rc) == 0 && rc[0] == 0 &&
              rc[1] == 0,
          "last permitted group");
    CHECK(
        pr.P[0]->prep_groups == TPC_MAX_PREP_GROUPS && pr.o[0]->grp == 1U,
        "group not charged exactly once");
    CHECK(pr.P[1]->prep_groups == 0U && pr.o[1]->grp == 0U &&
              pr.o[1]->grp_open == 0U,
          "evaluated group charged twice");
    CHECK(!pr.P[0]->dead && !tpc_off_dead(pr.o[0]) &&
              tpc_party_attempt(pr.P[0], att0) != NULL,
          "pairing not usable with the limit reached");

    /* A refusal sends nothing and waits for nothing; the short timeout
     * only bounds the test if a group is started by mistake. */
    CHECK(tpc_net_set_recv_timeout(&pr.net[0], 150U) == 0 &&
              tpc_net_set_recv_timeout(&pr.net[1], 150U) == 0,
          "set offline recv timeout");

    /* One group more: P0 refuses by its party record. */
    sent = pr.net[0].total_bytes_sent;
    CHECK(tpc_off_prepare_group(pr.o[0], pr.P[0], 1U, &att1) != 0,
          "prepare_group accepted a group beyond the limit");
    CHECK(pr.net[0].total_bytes_sent == sent,
          "prepare_group sent bytes for a group beyond the limit");
    CHECK(tpc_off_dead(pr.o[0]) == 1 && pr.P[0]->dead == 1 &&
              pr.P[0]->has_key == 0,
          "group beyond the limit did not retire the pairing");
    CHECK(tpc_party_attempt(pr.P[0], att0) == NULL &&
              tpc_party_attempt_status(pr.P[0], att0) != TPC_ATT_PREPARED,
          "prepared attempt survived retirement at the limit");

    /* The context holds the same limit, whatever the party record says. */
    pr.o[1]->grp = TPC_MAX_PREP_GROUPS;
    sent = pr.net[1].total_bytes_sent;
    memset(&dummy_in, 0, sizeof(dummy_in));
    CHECK(tpc_off_eval_group(pr.o[1], pr.P[1], 1U, &dummy_in) != 0,
          "eval_group accepted a group beyond the context limit");
    CHECK(pr.net[1].total_bytes_sent == sent,
          "eval_group sent bytes for a group beyond the limit");
    CHECK(tpc_off_dead(pr.o[1]) == 1 && pr.P[1]->dead == 1 &&
              pr.P[1]->prep_groups == 0U,
          "context limit did not retire the pairing");

    pairing_close(&pr);

    reopen = tpc_party_new(tpc_params_get(TPC_LEVEL_44), 0U);
    CHECK(reopen != NULL, "alloc reopen");
    CHECK(tpc_party_set_state_file(reopen, state_path) == 0,
          "replay state file");
    CHECK(reopen->prep_groups == TPC_MAX_PREP_GROUPS,
          "group count not persisted");
    CHECK(reopen->dead == 1, "retirement at the limit not persisted");
    tpc_party_free(reopen);

    (void)unlink(state_path);
    (void)rmdir(dir);
    printf(
        "group limit: evaluated group charged once, last permitted "
        "group prepared, next request refused with zero bytes sent "
        "and retired durably\n");
    return 0;
}

static int phase_pool_one(pairing_t *pr, int i)
{
    return off_pool_ensure(pr->o[i], 1U);
}

static int test_triple_batch_floor(void)
{
    static pairing_t pr;
    tpc_off_opts_t opts;
    tpc_off_meter_t m[TPC_OFF_NCAT];
    int rc[2];

    /* 1. sec = 64 without escape hatch: 2^16 request raised to 2^20. */
    memset(&opts, 0, sizeof(opts));
    opts.sec = 64U;
    opts.triple_batch = (size_t)1 << 16;
    CHECK(pairing_open(&pr, TPC_LEVEL_44, &opts, 21U) == 0, "open s64");
    CHECK(tpc_off_triple_batch(pr.o[0]) == ((size_t)1 << 20),
          "sec=64 batch floor not enforced on P0");
    CHECK(tpc_off_triple_batch(pr.o[1]) == ((size_t)1 << 20),
          "sec=64 batch floor not enforced on P1");
    tpc_off_reset_meters(pr.o[0]);
    tpc_off_reset_meters(pr.o[1]);
    CHECK(run_phase(&pr, phase_pool_one, rc) == 0 && rc[0] == 0 &&
              rc[1] == 0,
          "pool refill at 2^20");
    tpc_off_get_meters(pr.o[0], m);
    CHECK(m[TPC_OFF_TRIPLES].ands == ((uint64_t)1 << 20),
          "actual generated triple batch is not 2^20");
    CHECK(pr.o[0]->pool.n == ((size_t)1 << 20), "pool size is not 2^20");
    pairing_close(&pr);

    /* 2. sec = 0 (defaults to 64) without escape hatch: raised to 2^20. */
    memset(&opts, 0, sizeof(opts));
    opts.triple_batch = (size_t)1 << 16;
    CHECK(pairing_open(&pr, TPC_LEVEL_44, &opts, 22U) == 0,
          "open default sec");
    CHECK(tpc_off_triple_batch(pr.o[0]) == ((size_t)1 << 20),
          "default sec=64 batch floor not enforced");
    pairing_close(&pr);

    /* 3. sec = 64 with test-only API escape hatch: 2^16 honoured, and
     *    passing 0 restores the 2^20 floor. */
    memset(&opts, 0, sizeof(opts));
    opts.sec = 64U;
    CHECK(pairing_open_ex(&pr, TPC_LEVEL_44, &opts, 23U,
                          (size_t)1 << 16) == 0,
          "open s64 escape hatch");
    CHECK(tpc_off_triple_batch(pr.o[0]) == ((size_t)1 << 16),
          "escape hatch did not permit small batch");
    tpc_test_off_allow_small_batch(pr.o[0], 0U);
    CHECK(tpc_off_triple_batch(pr.o[0]) == ((size_t)1 << 20),
          "clearing escape hatch did not restore 2^20 floor");
    pairing_close(&pr);

    /* 4. sec = 40 without escape hatch: 2^16 honoured. */
    memset(&opts, 0, sizeof(opts));
    opts.sec = 40U;
    opts.triple_batch = (size_t)1 << 16;
    CHECK(pairing_open(&pr, TPC_LEVEL_44, &opts, 24U) == 0, "open s40");
    CHECK(tpc_off_triple_batch(pr.o[0]) == ((size_t)1 << 16),
          "sec=40 small batch should not be raised");
    pairing_close(&pr);

    /* 5. sec = 64 with larger override (2^21): preserved. */
    memset(&opts, 0, sizeof(opts));
    opts.sec = 64U;
    opts.triple_batch = (size_t)1 << 21;
    CHECK(pairing_open(&pr, TPC_LEVEL_44, &opts, 25U) == 0,
          "open s64 2^21");
    CHECK(tpc_off_triple_batch(pr.o[0]) == ((size_t)1 << 21),
          "larger triple_batch override was not preserved");
    pairing_close(&pr);

    printf(
        "triple batch floor: sec>=64 raises 2^16 -> 2^20 (verified real "
        "batch of 1048576 triples); escape hatch and sec=40 honoured\n");
    return 0;
}

typedef struct {
    size_t m;
    const uint32_t *x[2];
    uint32_t *mac[2];
    uint32_t *key[2];
    uint8_t lambda[2][TPC_MAC_REPS];
    uint8_t *leaf_p[2];
    uint8_t *leaf_v[2];
} zq_vole_test_ctx_t;

static zq_vole_test_ctx_t g_zq_ctx;

static int phase_zq_vole_roundtrip(pairing_t *pr, int i)
{
    return tpc_test_off_zq_vole_roundtrip(
        pr->o[i], g_zq_ctx.m, g_zq_ctx.x[i], g_zq_ctx.mac[i],
        g_zq_ctx.key[i], g_zq_ctx.lambda[i], g_zq_ctx.leaf_p[i],
        g_zq_ctx.leaf_v[i]);
}

static int test_zq_vole_independent_of_delta(void)
{
    enum { ZQ_TEST_M = 16 };
    static pairing_t pr;
    tpc_off_opts_t opts;
    uint32_t x[2][ZQ_TEST_M];
    uint32_t mac[2][TPC_MAC_REPS * ZQ_TEST_M];
    uint32_t key[2][TPC_MAC_REPS * ZQ_TEST_M];
    tpc_gf_t saved_delta[2];
    tpc_tinyot_stats_t st_before[2];
    tpc_tinyot_stats_t st_after[2];
    uint8_t zero16[16];
    int rc[2];
    size_t p;
    size_t t;
    size_t e;
    size_t j;
    int status = 1;

    memset(&opts, 0, sizeof(opts));
    memset(&g_zq_ctx, 0, sizeof(g_zq_ctx));
    memset(zero16, 0, sizeof(zero16));
    CHECK(pairing_open_ex(&pr, TPC_LEVEL_44, &opts, 29U,
                          (size_t)1 << 16) == 0,
          "pairing");

    g_zq_ctx.m = ZQ_TEST_M;
    for (p = 0U; p < 2U; p++) {
        g_zq_ctx.x[p] = x[p];
        g_zq_ctx.mac[p] = mac[p];
        g_zq_ctx.key[p] = key[p];
        g_zq_ctx.leaf_p[p] =
            (uint8_t *)calloc(TPC_MAC_REPS * OFF_LEAVES, 16U);
        g_zq_ctx.leaf_v[p] =
            (uint8_t *)calloc(TPC_MAC_REPS * OFF_LEAVES, 16U);
        if (g_zq_ctx.leaf_p[p] == NULL || g_zq_ctx.leaf_v[p] == NULL) {
            goto cleanup;
        }
        for (j = 0U; j < ZQ_TEST_M; j++) {
            x[p][j] = (uint32_t)((rnd64() + p * 17U + j) % TPC_Q_U32);
        }
        tpc_tinyot_get_stats(pr.o[p]->bo, &st_before[p]);
        /* Perturb each party's cached bit-backend Delta so any use of
         * o->delta to mask GGM level sums mismatches the peer's COT MACs.
         */
        saved_delta[p] = pr.o[p]->delta;
        pr.o[p]->delta.lo ^= 0xA5A5A5A5A5A5A5A5ULL;
        pr.o[p]->delta.hi ^= 0x5A5A5A5A5A5A5A5AULL;
    }

    if (run_phase(&pr, phase_zq_vole_roundtrip, rc) != 0 || rc[0] != 0 ||
        rc[1] != 0) {
        fprintf(stderr,
                "FAIL [%s:%d]: zq_vole_init failed under perturbed "
                "Delta (rc=%d,%d)\n",
                __FILE__, __LINE__, rc[0], rc[1]);
        goto cleanup;
    }

    for (p = 0U; p < 2U; p++) {
        pr.o[p]->delta = saved_delta[p];
        tpc_tinyot_get_stats(pr.o[p]->bo, &st_after[p]);
        if (st_after[p].cot_count != st_before[p].cot_count ||
            st_after[p].cot_sent != st_before[p].cot_sent ||
            st_after[p].cot_recv != st_before[p].cot_recv) {
            fprintf(stderr,
                    "FAIL [%s:%d]: zq_vole_init consumed Delta-keyed "
                    "Ferret COTs on P%zu\n",
                    __FILE__, __LINE__, p);
            goto cleanup;
        }
        if (st_after[p].proto_sent <= st_before[p].proto_sent) {
            fprintf(stderr,
                    "FAIL [%s:%d]: zq_vole_init did not run base ROT "
                    "traffic on P%zu\n",
                    __FILE__, __LINE__, p);
            goto cleanup;
        }
    }

    for (p = 0U; p < 2U; p++) {
        size_t v = 1U - p;
        for (t = 0U; t < TPC_MAC_REPS; t++) {
            for (e = 0U; e < OFF_LEAVES; e++) {
                const uint8_t *lp =
                    g_zq_ctx.leaf_p[p] + (t * OFF_LEAVES + e) * 16U;
                const uint8_t *lv =
                    g_zq_ctx.leaf_v[v] + (t * OFF_LEAVES + e) * 16U;
                if (e == g_zq_ctx.lambda[v][t]) {
                    if (memcmp(lv, zero16, 16U) != 0) {
                        fprintf(stderr,
                                "FAIL [%s:%d]: punctured Z_q GGM leaf "
                                "not zeroed\n",
                                __FILE__, __LINE__);
                        goto cleanup;
                    }
                } else if (memcmp(lv, lp, 16U) != 0) {
                    fprintf(stderr,
                            "FAIL [%s:%d]: reconstructed Z_q GGM leaf "
                            "mismatch\n",
                            __FILE__, __LINE__);
                    goto cleanup;
                }
            }
            for (j = 0U; j < ZQ_TEST_M; j++) {
                uint64_t want =
                    ((uint64_t)mac[p][t * ZQ_TEST_M + j] +
                     (uint64_t)x[p][j] * (uint64_t)g_zq_ctx.lambda[v][t]) %
                    (uint64_t)TPC_Q_U32;
                if (key[v][t * ZQ_TEST_M + j] != (uint32_t)want) {
                    fprintf(stderr,
                            "FAIL [%s:%d]: Z_q commitment MAC relation "
                            "mismatch\n",
                            __FILE__, __LINE__);
                    goto cleanup;
                }
            }
        }
    }

    printf(
        "keygen Z_q sVOLE GGM setup: independent of bit Delta "
        "(0 Ferret COTs, all %u x %u leaves and %u Z_q commitments "
        "verified)\n",
        TPC_MAC_REPS, OFF_LEAVES, (unsigned)ZQ_TEST_M);
    status = 0;

cleanup:
    free(g_zq_ctx.leaf_p[0]);
    free(g_zq_ctx.leaf_p[1]);
    free(g_zq_ctx.leaf_v[0]);
    free(g_zq_ctx.leaf_v[1]);
    memset(&g_zq_ctx, 0, sizeof(g_zq_ctx));
    pairing_close(&pr);
    return status;
}

int main(int argc, char **argv)
{
    int i;
    if (test_fields() != 0 || test_code() != 0) {
        return 1;
    }
    if (argc < 2) {
        if (test_level(TPC_LEVEL_44) != 0 ||
            test_retired_party_refused() != 0 ||
            test_offline_recv_timeout_retire() != 0 ||
            test_group_limit_retire() != 0 ||
            test_triple_batch_floor() != 0 ||
            test_zq_vole_independent_of_delta() != 0) {
            return 1;
        }
    }
    for (i = 1; i < argc; i++) {
        if (test_level((tpc_level_t)atoi(argv[i])) != 0) {
            return 1;
        }
    }
    printf("test_offline_units: PASS\n");
    return 0;
}
