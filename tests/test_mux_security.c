/*
 * Regression tests for multiplexed lane security invariants:
 *   1. TinyOT MAC-check coin freezing across concurrent lanes:
 *      Two lanes run over one transport: lane 0 calls tpc_tinyot_check()
 *      while lane 1 sends one filler exchange and then opens 512
 *      authenticated bits so the opening travels in the flight where P1
 *      reveals its coin share. A rushing P0 derives the linear-check
 *      weights from that coin, selects a non-empty GF(2)^128 kernel subset
 *      of the 512 opened shares, and flips those bits before sending.
 *      Because tpc_tinyot_check() freezes the pending-opening batch before
 *      drawing its coin, the late openings remain pending after the
 *      multiplexed call and are checked under a fresh independent coin in
 *      the subsequent check, where the honest P1 detects the flips and
 *      aborts.
 *   2. Triple-pool refill guard while multiplexed lanes are active:
 *      (a) Direct two-lane mux on an offline context with an exhausted
 *          pool: verifies off_pool_ensure() refuses to release or refill
 *          the pool while lanes_active is set, fails closed (o->dead = 1),
 *          and leaves the existing pool allocation untouched for peer
 *          lanes.
 *      (b) Real tpc_off_prepare_group() with a forced 1-triple pool
 *          shortfall: verifies the group fails closed and retires both
 *          parties when a lane would otherwise trigger a pool refill.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bool/tinyot.h"
#include "net.h"
#include "offline/internal.h"
#include "offline_pair.h"
#include "testing.h"
#include "tinyot_pair.h"

#define OPEN_N 512U
#define TAG_WORDS ((OPEN_N + 63U) / 64U)

static int failures = 0;

#define CHECK(cond, ...)                  \
    do {                                  \
        if (!(cond)) {                    \
            printf("FAIL: " __VA_ARGS__); \
            printf("\n");                 \
            failures++;                   \
        }                                 \
    } while (0)

typedef struct {
    int mode;
    uint8_t own_bits[OPEN_N];
    uint8_t opened[OPEN_N];
    int mux_check_rc;
    int open_rc;
    size_t pending_after_mux;
    int final_check_rc;
    size_t flipped;
} coin_freeze_out_t;

typedef struct {
    tpc_tinyot_t *bo;
    tpc_net_t *net;
    tpc_abits_t *x;
    coin_freeze_out_t *po;
} coin_lane_arg_t;

typedef struct {
    tpc_tinyot_t *bo;
    int mode;
    size_t flipped;
} rush_ctx_t;

static int lane_check_fn(void *arg)
{
    coin_lane_arg_t *a = (coin_lane_arg_t *)arg;
    a->po->mux_check_rc = tpc_tinyot_check(a->bo);
    return 0;
}

static int lane_open_fn(void *arg)
{
    coin_lane_arg_t *a = (coin_lane_arg_t *)arg;
    uint8_t s = 0x5AU;
    uint8_t r = 0U;
    if (tpc_net_exchange(a->net, &s, 1U, &r, 1U) != 0) {
        a->po->open_rc = -2;
        return 0;
    }
    a->po->open_rc = tpc_tinyot_open(a->bo, a->x, a->po->opened);
    return 0;
}

/*
 * Find a non-empty subset of n 128-bit vectors whose XOR is zero via
 * Gaussian elimination over GF(2)^128. Returns subset cardinality.
 */
static size_t find_xor_kernel(const uint8_t *chi, size_t n, uint8_t *sel)
{
    typedef struct {
        uint64_t v[2];
        uint64_t tag[TAG_WORDS];
    } row_t;
    row_t basis[128];
    int have[128];
    size_t i;
    size_t cnt = 0U;
    int b;

    memset(have, 0, sizeof(have));
    for (i = 0U; i < n; i++) {
        row_t cur;
        memset(&cur, 0, sizeof(cur));
        memcpy(cur.v, chi + 16U * i, 16U);
        cur.tag[i / 64U] |= 1ULL << (i % 64U);
        for (b = 127; b >= 0; b--) {
            size_t k;
            if (!((cur.v[b / 64] >> (b % 64)) & 1ULL)) {
                continue;
            }
            if (!have[b]) {
                basis[b] = cur;
                have[b] = 1;
                break;
            }
            cur.v[0] ^= basis[b].v[0];
            cur.v[1] ^= basis[b].v[1];
            for (k = 0U; k < TAG_WORDS; k++) {
                cur.tag[k] ^= basis[b].tag[k];
            }
        }
        if (b < 0) {
            size_t j;
            for (j = 0U; j < n; j++) {
                sel[j] = (uint8_t)((cur.tag[j / 64U] >> (j % 64U)) & 1ULL);
                cnt += sel[j];
            }
            return cnt;
        }
    }
    return 0U;
}

static void rush_open_cb(void *ctx, uint64_t round, size_t n_lanes,
                         void **tx, const size_t *tx_len, void **rx,
                         const size_t *rx_len)
{
    rush_ctx_t *rc = (rush_ctx_t *)ctx;
    uint8_t mine[32];
    uint8_t xored[32];
    uint8_t pid[32];
    uint8_t sel[OPEN_N];
    uint8_t *chi;
    uint64_t ctr = 0ULL;
    size_t i;
    size_t cnt;

    (void)round;
    if (n_lanes < 2U) {
        return;
    }
    /* Match the flight where P1 reveals its coin share (lane 0) and both
     * parties exchange the 512-bit opening (lane 1). */
    if (!(rx_len[0] == 32U && tx_len[0] == 0U &&
          tx_len[1] == (OPEN_N + 7U) / 8U)) {
        return;
    }
    memset(sel, 0, sizeof(sel));
    if (rc->mode == 1) {
        tpc_test_tinyot_last_coin_share(rc->bo, mine, &ctr);
        for (i = 0U; i < 32U; i++) {
            xored[i] = (uint8_t)(mine[i] ^ ((const uint8_t *)rx[0])[i]);
        }
        tpc_tinyot_pid(rc->bo, pid);
        chi = (uint8_t *)malloc(16U * OPEN_N);
        if (chi == NULL) {
            return;
        }
        tpc_test_tinyot_open_chi(pid, ctr, xored, OPEN_N, chi);
        cnt = find_xor_kernel(chi, OPEN_N, sel);
        free(chi);
    } else {
        cnt = 0U;
        for (i = 0U; i < OPEN_N; i += 7U) {
            sel[i] = 1U;
            cnt++;
        }
    }
    for (i = 0U; i < OPEN_N; i++) {
        if (sel[i]) {
            ((uint8_t *)tx[1])[i >> 3] ^= (uint8_t)(1U << (i & 7U));
        }
    }
    rc->flipped = cnt;
}

static int coin_freeze_party(int party, tpc_net_t *net, void *arg)
{
    coin_freeze_out_t *po = (coin_freeze_out_t *)arg;
    tpc_tinyot_t *bo = tpc_tinyot_new(party, net);
    tpc_abits_t x;
    coin_lane_arg_t la;
    tpc_net_mux_task_t tasks[2];
    rush_ctx_t rctx;
    int rc;

    if (bo == NULL) {
        return -10;
    }
    memset(&x, 0, sizeof(x));
    if (tpc_tinyot_abits(bo, OPEN_N, &x) != 0) {
        tpc_tinyot_free(bo);
        return -11;
    }
    memcpy(po->own_bits, x.bit, OPEN_N);

    la.bo = bo;
    la.net = net;
    la.x = &x;
    la.po = po;

    memset(tasks, 0, sizeof(tasks));
    tasks[0].fn = lane_check_fn;
    tasks[0].arg = &la;
    tasks[1].fn = lane_open_fn;
    tasks[1].arg = &la;

    rctx.bo = bo;
    rctx.mode = po->mode;
    rctx.flipped = 0U;
    if (party == 0 && po->mode != 0) {
        tpc_test_net_set_mux_rush_hook(net, rush_open_cb, &rctx);
    }
    rc = tpc_net_mux_run(net, tasks, 2U);
    tpc_test_net_set_mux_rush_hook(net, NULL, NULL);

    po->flipped = rctx.flipped;
    po->pending_after_mux = tpc_tinyot_pending_count(bo);
    if (rc == 0 && po->mux_check_rc == 0) {
        po->final_check_rc = tpc_tinyot_check(bo);
    }

    tpc_abits_release(&x);
    tpc_tinyot_free(bo);
    return rc;
}

static void test_tinyot_check_coin_freeze(void)
{
    int mode;
    for (mode = 0; mode <= 2; mode++) {
        coin_freeze_out_t po[2];
        int rc[2];
        size_t i;
        size_t wrong = 0U;
        int accepted;

        memset(po, 0, sizeof(po));
        po[0].mode = mode;
        po[1].mode = mode;
        po[0].mux_check_rc = po[1].mux_check_rc = -99;
        po[0].open_rc = po[1].open_rc = -99;
        po[0].final_check_rc = po[1].final_check_rc = -99;

        CHECK(tinyot_run_pair(coin_freeze_party, &po[0], &po[1], rc) == 0,
              "coin-freeze pair setup (mode %d)", mode);
        for (i = 0U; i < OPEN_N; i++) {
            uint8_t truth =
                (uint8_t)(po[0].own_bits[i] ^ po[1].own_bits[i]);
            if (po[1].opened[i] != truth) {
                wrong++;
            }
        }
        accepted = (po[1].mux_check_rc == 0 && po[1].final_check_rc == 0);
        printf(
            "  mode %d (%s): P0 flipped %zu of %u bits; honest P1: "
            "open_rc=%d, mux_check_rc=%d, pending_after_mux=%zu, "
            "final_check_rc=%d, wrong_accepted=%zu\n",
            mode,
            mode == 0 ? "honest"
                      : (mode == 1 ? "rushing P0 using coin"
                                   : "control flips without coin"),
            po[0].flipped, OPEN_N, po[1].open_rc, po[1].mux_check_rc,
            po[1].pending_after_mux, po[1].final_check_rc,
            accepted ? wrong : (size_t)0U);

        CHECK(po[1].open_rc == 0, "mode %d: open_rc", mode);
        CHECK(po[1].mux_check_rc == 0,
              "mode %d: pre-frozen empty batch check passes", mode);
        CHECK(po[1].pending_after_mux == OPEN_N,
              "mode %d: late openings remain pending after mux (got %zu)",
              mode, po[1].pending_after_mux);
        if (mode == 0) {
            CHECK(po[1].final_check_rc == 0 && wrong == 0U,
                  "mode 0: honest check passes with 0 wrong bits");
        } else {
            CHECK(po[0].flipped > 0U, "mode %d: P0 flipped > 0 bits",
                  mode);
            CHECK(po[1].final_check_rc == -1,
                  "mode %d: honest P1 must abort on flipped openings",
                  mode);
        }
    }
}

typedef struct {
    tpc_off_t *o;
    int lane0_rc;
    int lane1_rc;
    int mux_rc;
    int pool_preserved;
    int dead_after;
} pool_guard_res_t;

static int pool_hold_lane_fn(void *arg)
{
    pool_guard_res_t *r = (pool_guard_res_t *)arg;
    uint8_t s = 0x11U;
    uint8_t v = 0U;
    r->lane0_rc = tpc_net_exchange(r->o->net, &s, 1U, &v, 1U);
    return r->lane0_rc;
}

static int pool_refill_lane_fn(void *arg)
{
    pool_guard_res_t *r = (pool_guard_res_t *)arg;
    aw_t x = aw_zero();
    aw_t y = aw_zero();
    aw_t z = aw_zero();
    r->lane1_rc = off_and(r->o, TPC_OFF_ONEHOT, 1U, &x, &y, &z);
    return r->lane1_rc;
}

static pool_guard_res_t g_pool_res[2];

static int phase_pool_guard_direct(pairing_t *pr, int i)
{
    tpc_off_t *o = pr->o[i];
    pool_guard_res_t *r = &g_pool_res[i];
    const uint8_t *orig_a;
    size_t orig_n;
    tpc_net_mux_task_t tasks[2];

    memset(r, 0, sizeof(*r));
    r->o = o;
    if (off_pool_ensure(o, 1U) != 0) {
        return -10;
    }
    orig_a = o->pool.a.bit;
    orig_n = o->pool.n;
    o->pool_pos = o->pool.n;

    memset(tasks, 0, sizeof(tasks));
    tasks[0].fn = pool_hold_lane_fn;
    tasks[0].arg = r;
    tasks[1].fn = pool_refill_lane_fn;
    tasks[1].arg = r;

    o->lanes_active = 1;
    r->mux_rc = tpc_net_mux_run(o->net, tasks, 2U);
    o->lanes_active = 0;

    r->pool_preserved =
        (o->pool.a.bit == orig_a && o->pool.n == orig_n) ? 1 : 0;
    r->dead_after = o->dead;
    return 0;
}

static void test_pool_refill_blocked_in_lanes(void)
{
    pairing_t pr;
    tpc_off_opts_t opts;
    int rc[2];
    int i;

    memset(&opts, 0, sizeof(opts));
    opts.sec = 40U;
    CHECK(pairing_open_ex(&pr, TPC_LEVEL_44, &opts, 0x31U, 1024U) == 0,
          "direct pool-guard pairing open");
    CHECK(run_phase(&pr, phase_pool_guard_direct, rc) == 0 && rc[0] == 0 &&
              rc[1] == 0,
          "direct pool-guard phase ran");
    for (i = 0; i < 2; i++) {
        printf(
            "  direct pool guard P%d: mux_rc=%d, lane1_rc=%d, "
            "pool_preserved=%d, o->dead=%d\n",
            i, g_pool_res[i].mux_rc, g_pool_res[i].lane1_rc,
            g_pool_res[i].pool_preserved, g_pool_res[i].dead_after);
        CHECK(g_pool_res[i].mux_rc == -1,
              "P%d: mux fails when lane attempts pool refill", i);
        CHECK(g_pool_res[i].lane1_rc == -1,
              "P%d: off_and fails when lanes_active is set", i);
        CHECK(g_pool_res[i].pool_preserved == 1,
              "P%d: pool allocation not freed while lanes active", i);
        CHECK(g_pool_res[i].dead_after == 1,
              "P%d: offline context marked dead", i);
    }
    pairing_close(&pr);
}

static void test_prepare_group_pool_shortfall(void)
{
    pairing_t pr;
    tpc_off_opts_t opts;
    uint32_t att = 0U;
    int rc[2];

    memset(&opts, 0, sizeof(opts));
    opts.sec = 40U;
    CHECK(pairing_open_ex(&pr, TPC_LEVEL_44, &opts, 0x32U, 1U) == 0,
          "prepare-group pool-shortfall pairing open");
    tpc_test_off_set_pool_shortfall(pr.o[0], 1U);
    tpc_test_off_set_pool_shortfall(pr.o[1], 1U);
    CHECK(pairing_prepare_real(&pr, 1U, &att, rc) == 0,
          "prepare-group pool-shortfall phase ran");
    printf(
        "  prepare_group pool shortfall: rc=(%d,%d), o->dead=(%d,%d), "
        "P->dead=(%d,%d)\n",
        rc[0], rc[1], pr.o[0]->dead, pr.o[1]->dead, pr.P[0]->dead,
        pr.P[1]->dead);
    CHECK(rc[0] != 0 && rc[1] != 0,
          "prepare_group must fail closed on lane pool shortfall");
    CHECK(pr.o[0]->dead == 1 && pr.o[1]->dead == 1,
          "both offline contexts must be marked dead");
    CHECK(pr.P[0]->dead == 1 && pr.P[1]->dead == 1,
          "both parties must be retired");
    pairing_close(&pr);
}

int main(void)
{
    printf("test_mux_security: TinyOT check coin freeze across lanes\n");
    test_tinyot_check_coin_freeze();
    printf(
        "test_mux_security: triple-pool refill guard while lanes "
        "active\n");
    test_pool_refill_blocked_in_lanes();
    test_prepare_group_pool_shortfall();
    if (failures != 0) {
        printf("test_mux_security: FAIL (%d failure(s))\n", failures);
        return 1;
    }
    printf("test_mux_security: PASS\n");
    return 0;
}
