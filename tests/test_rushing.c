/*
 * Security tests for rushing-safe equality checks, coin commitment
 * ordering and counter binding, and uniform Z_q PRG sampling:
 *   1. TinyOT MAC check (tpc_tinyot_check): rushing party echoes both the
 *      honest party's commitment and opening, or commits its own value and
 *      echoes the honest party's opening (both P0 and P1 cheating).
 *   2. TinyOT triple generation (tpc_tinyot_triples): wire-level rushing
 *      proxy replaces a cheating party's final equality-check commitment
 *      and opening with echoes of the honest party's messages (both P0 and
 *      P1 cheating).
 *   3. Offline equality test (off_equal): rushing party flips the opened
 *      equality bit for unequal inputs and echoes the honest party's check
 *      commitment and opening (both P0 and P1 cheating).
 *   4. GMW private-output MAC check (tpc_gmw_eval): rushing party flips a
 *      private output share and echoes the honest party's output check
 *      digest (both P0 and P1 cheating).
 *   5. Offline coin toss (off_coin): verifies that P1 waits for P0's
 *      commitment before revealing its share, rejects mismatched openings,
 *      and binds the monotonic coin counter into every commitment.
 *   6. Uniform Z_q sampling (tpc_prg_expand_mod_q and tpc_prg_mod_q):
 *      determinism, range [0, q), and 64-bucket chi-square test over 10^6
 *      samples.
 */

#include <errno.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "bool/gmw.h"
#include "bool/tinyot.h"
#include "net.h"
#include "offline/internal.h"
#include "params.h"
#include "prg.h"
#include "tinyot_pair.h"

static int failures = 0;

#define CHECK(cond, ...)                  \
    do {                                  \
        if (!(cond)) {                    \
            printf("FAIL: " __VA_ARGS__); \
            printf("\n");                 \
            failures++;                   \
        }                                 \
    } while (0)

static void put_le64(uint8_t out[8], uint64_t v)
{
    unsigned int i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

/*
 * Participate honestly in the 3-message coin commitment protocol on `net`
 * using tag TPC_TAG_COIN, `pid`, and `ctr`.
 */
static int raw_coin_honest(int party, tpc_net_t *net,
                           const uint8_t pid[32], uint64_t ctr)
{
    uint8_t mine[32];
    uint8_t theirs[32];
    uint8_t com[32];
    uint8_t cin[1 + 32 + 8 + 32];
    size_t i;

    for (i = 0U; i < 32U; i++) {
        mine[i] = (uint8_t)(0xA0U + (uint8_t)i + (uint8_t)party);
    }
    cin[0] = TPC_TAG_COIN;
    memcpy(cin + 1, pid, 32U);
    put_le64(cin + 33, ctr);
    if (party == 0) {
        memcpy(cin + 41, mine, 32U);
        tpc_shake256(com, 32U, cin, sizeof(cin));
        if (tpc_net_send(net, com, 32U) != 0 ||
            tpc_net_recv(net, theirs, 32U) != 0 ||
            tpc_net_send(net, mine, 32U) != 0) {
            return -1;
        }
    } else {
        if (tpc_net_recv(net, com, 32U) != 0 ||
            tpc_net_send(net, mine, 32U) != 0 ||
            tpc_net_recv(net, theirs, 32U) != 0) {
            return -1;
        }
    }
    return 0;
}

/*
 * Execute a rushing echo attack against TinyOT's commit-then-open
 * compare(): echo_commit == 1: wait for peer's 32B commitment, echo it;
 * then wait for peer's 48B opening, echo it. echo_commit == 0: send own
 * 32B commitment while receiving peer's, then wait for peer's 48B opening
 * and echo it.
 */
static int rush_compare_echo(tpc_net_t *net, int echo_commit)
{
    uint8_t com_peer[32];
    uint8_t open_peer[48];

    if (echo_commit) {
        if (tpc_net_recv(net, com_peer, 32U) != 0 ||
            tpc_net_send(net, com_peer, 32U) != 0) {
            return -1;
        }
    } else {
        uint8_t fake_com[32];
        memset(fake_com, 0x5AU, sizeof(fake_com));
        if (tpc_net_exchange(net, fake_com, 32U, com_peer, 32U) != 0) {
            return -1;
        }
    }
    if (tpc_net_recv(net, open_peer, 48U) != 0 ||
        tpc_net_send(net, open_peer, 48U) != 0) {
        return -1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 1. TinyOT MAC check (tpc_tinyot_check) rushing-echo tests
 * -------------------------------------------------------------------------
 */

typedef struct {
    int cheater;
    int echo_commit;
    int rc_check;
    int rc_after;
} tinyot_rush_arg_t;

static int tinyot_rush_party(int party, tpc_net_t *net, void *arg)
{
    tinyot_rush_arg_t *a = (tinyot_rush_arg_t *)arg;
    tpc_tinyot_t *ctx = tpc_tinyot_new(party, net);
    tpc_abits_t ab;
    uint8_t opened[64];
    int rc = 0;

    memset(&ab, 0, sizeof(ab));
    a->rc_check = 0;
    a->rc_after = 0;
    if (ctx == NULL) {
        a->rc_check = -1;
        return -1;
    }
    if (tpc_tinyot_abits(ctx, 64U, &ab) != 0) {
        tpc_tinyot_free(ctx);
        a->rc_check = -1;
        return -1;
    }
    if (a->cheater) {
        /* Corrupt one opened bit share so the honest accumulator differs.
         */
        ab.bit[0] ^= 1U;
    }
    if (tpc_tinyot_open(ctx, &ab, opened) != 0) {
        tpc_abits_release(&ab);
        tpc_tinyot_free(ctx);
        a->rc_check = -1;
        return -1;
    }
    if (!a->cheater) {
        tpc_abits_t extra;
        memset(&extra, 0, sizeof(extra));
        a->rc_check = tpc_tinyot_check(ctx);
        a->rc_after = tpc_tinyot_abits(ctx, 1U, &extra);
        tpc_abits_release(&extra);
        rc = a->rc_check;
    } else {
        uint8_t pid[32];
        uint64_t ctr;
        tpc_tinyot_pid(ctx, pid);
        ctr = tpc_tinyot_next_coin_ctr(ctx);
        if (raw_coin_honest(party, net, pid, ctr) != 0 ||
            rush_compare_echo(net, a->echo_commit) != 0) {
            rc = -1;
        }
        a->rc_check = rc;
    }
    tpc_abits_release(&ab);
    tpc_tinyot_free(ctx);
    return rc;
}

static void test_tinyot_check_rushing(void)
{
    int cheater_id;
    int echo_com;

    for (cheater_id = 0; cheater_id < 2; cheater_id++) {
        for (echo_com = 0; echo_com < 2; echo_com++) {
            tinyot_rush_arg_t a[2];
            int rc[2];
            int honest = 1 - cheater_id;
            memset(a, 0, sizeof(a));
            a[cheater_id].cheater = 1;
            a[0].echo_commit = a[1].echo_commit = echo_com;
            CHECK(
                tinyot_run_pair(tinyot_rush_party, &a[0], &a[1], rc) == 0,
                "tinyot_check rushing harness");
            CHECK(a[honest].rc_check == -1,
                  "tinyot_check: honest P%d accepted rushing P%d "
                  "(echo_commit=%d)",
                  honest, cheater_id, echo_com);
            CHECK(a[honest].rc_after == -1,
                  "tinyot_check: honest P%d did not lock context after "
                  "abort",
                  honest);
        }
    }
    printf(
        "tinyot_check rushing-echo (P0/P1, commit+open/open-only): "
        "PASS\n");
}

/* -------------------------------------------------------------------------
 * 2. TinyOT triple generation (tpc_tinyot_triples) wire-level rushing
 * proxy
 * -------------------------------------------------------------------------
 */

static int fd_read_exact(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0U;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int fd_write_exact(int fd, const uint8_t *buf, size_t len)
{
    size_t sent = 0U;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

typedef struct {
    int fd_side[2];
    int cheater;
    size_t prefix[2];
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int setup_done_cnt;
    int proxy_armed;
    int stop;
} triples_proxy_t;

/*
 * Transparently relay between party 0 and party 1 during setup. Once both
 * parties finish setup and pause at the barrier, arm the byte counters and
 * release them into tpc_tinyot_triples(). After forwarding `prefix[0]`
 * bytes from P0 and `prefix[1]` bytes from P1 (everything before
 * compare()), intercept compare() and echo the honest party's 32-byte
 * commitment and 48-byte opening back to it.
 */
static void *triples_proxy_main(void *arg)
{
    triples_proxy_t *px = (triples_proxy_t *)arg;
    size_t relayed[2] = {0U, 0U};
    int armed_now = 0;
    int attack_done = 0;

    for (;;) {
        struct pollfd pfds[2];
        int i;
        int pr;
        int stop_now;

        pthread_mutex_lock(&px->mu);
        if (!armed_now && px->setup_done_cnt == 2) {
            armed_now = 1;
            px->proxy_armed = 1;
            pthread_cond_broadcast(&px->cv);
        }
        stop_now = px->stop;
        pthread_mutex_unlock(&px->mu);
        if (stop_now) {
            break;
        }

        if (armed_now && !attack_done && relayed[0] == px->prefix[0] &&
            relayed[1] == px->prefix[1]) {
            const int h = 1 - px->cheater;
            const int c = px->cheater;
            uint8_t com_h[32];
            uint8_t com_c[32];
            uint8_t open_h[48];
            uint8_t open_c[48];

            /* Round 1: read honest commitment and echo it back to honest.
             */
            if (fd_read_exact(px->fd_side[h], com_h, 32U) != 0 ||
                fd_read_exact(px->fd_side[c], com_c, 32U) != 0) {
                break;
            }
            if (fd_write_exact(px->fd_side[h], com_h, 32U) != 0 ||
                fd_write_exact(px->fd_side[c], com_h, 32U) != 0) {
                break;
            }
            /* Round 2: read honest opening and echo it back to honest. */
            if (fd_read_exact(px->fd_side[h], open_h, 48U) != 0 ||
                fd_read_exact(px->fd_side[c], open_c, 48U) != 0) {
                break;
            }
            if (fd_write_exact(px->fd_side[h], open_h, 48U) != 0 ||
                fd_write_exact(px->fd_side[c], open_h, 48U) != 0) {
                break;
            }
            attack_done = 1;
            continue;
        }

        for (i = 0; i < 2; i++) {
            pfds[i].fd = px->fd_side[i];
            pfds[i].events = 0;
            if (!armed_now || attack_done || relayed[i] < px->prefix[i]) {
                pfds[i].events = POLLIN;
            }
            pfds[i].revents = 0;
        }
        pr = poll(pfds, 2, 5);
        if (pr <= 0) {
            continue;
        }
        for (i = 0; i < 2; i++) {
            if (pfds[i].revents & POLLIN) {
                uint8_t buf[4096];
                size_t want = sizeof(buf);
                ssize_t n;
                if (armed_now && !attack_done) {
                    size_t rem = px->prefix[i] - relayed[i];
                    if (rem < want) {
                        want = rem;
                    }
                }
                n = read(px->fd_side[i], buf, want);
                if (n <= 0) {
                    return NULL;
                }
                if (fd_write_exact(px->fd_side[1 - i], buf, (size_t)n) !=
                    0) {
                    return NULL;
                }
                if (armed_now && !attack_done) {
                    relayed[i] += (size_t)n;
                }
            } else if (pfds[i].revents & (POLLHUP | POLLERR)) {
                return NULL;
            }
        }
    }
    return NULL;
}

typedef struct {
    int party;
    int cheater;
    int fd;
    size_t n;
    unsigned sec;
    triples_proxy_t *px;
    int rc_gen;
} triples_slot_t;

static void *triples_party_thread(void *arg)
{
    triples_slot_t *s = (triples_slot_t *)arg;
    tpc_net_t net;
    tpc_tinyot_t *ctx;
    tpc_triples_t tr;

    memset(&net, 0, sizeof(net));
    net.rx_fd = s->fd;
    net.tx_fd = s->fd;
    net.party_id = (uint8_t)s->party;
    net.separate_fds = 0;
    s->rc_gen = -1;

    ctx = tpc_tinyot_new(s->party, &net);
    if (ctx == NULL) {
        return NULL;
    }

    /* Synchronize after Ferret bootstrap so the proxy arms at byte 0. */
    pthread_mutex_lock(&s->px->mu);
    s->px->setup_done_cnt++;
    while (!s->px->proxy_armed) {
        pthread_cond_wait(&s->px->cv, &s->px->mu);
    }
    pthread_mutex_unlock(&s->px->mu);

    if (s->party == s->cheater) {
        tpc_tinyot_inject_fault(ctx, TPC_TINYOT_FAULT_MAC, 0U);
    }
    s->rc_gen = tpc_tinyot_triples(ctx, s->n, s->sec, &tr);
    tpc_triples_release(&tr);
    tpc_tinyot_free(ctx);
    return NULL;
}

static void test_tinyot_triples_rushing(void)
{
    const size_t n = 16U;
    const unsigned sec = 40U;
    const int bsz = tpc_tinyot_bucket_size(sec, n);
    const size_t B = (size_t)bsz;
    const size_t C = B;
    const size_t first = B * n;
    const size_t mr = B * first + C;
    const size_t pbytes = (mr + 7U) / 8U;
    const size_t n_all = 3U * C + 2U * first * (B - 1U) + n * (B - 1U);
    const size_t ob = (n_all + 7U) / 8U;
    int cheater_id;

    CHECK(bsz > 0, "valid bucket size");
    for (cheater_id = 0; cheater_id < 2; cheater_id++) {
        int sv0[2];
        int sv1[2];
        triples_proxy_t px;
        triples_slot_t slot[2];
        pthread_t pth;
        pthread_t th[2];
        int i;

        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv0) == 0,
              "socketpair 0");
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv1) == 0,
              "socketpair 1");

        memset(&px, 0, sizeof(px));
        px.fd_side[0] = sv0[1];
        px.fd_side[1] = sv1[1];
        px.cheater = cheater_id;
        /*
         * Exact byte counts sent in tpc_tinyot_triples before compare():
         *   2 exchanges of pbytes + coin("tinyot-bucket") + exchange of ob
         *   + coin("tinyot-check").
         * P0 sends 64B per coin (commit + opening); P1 sends 32B per coin.
         */
        px.prefix[0] = 2U * pbytes + 64U + ob + 64U;
        px.prefix[1] = 2U * pbytes + 32U + ob + 32U;
        pthread_mutex_init(&px.mu, NULL);
        pthread_cond_init(&px.cv, NULL);

        pthread_create(&pth, NULL, triples_proxy_main, &px);
        for (i = 0; i < 2; i++) {
            memset(&slot[i], 0, sizeof(slot[i]));
            slot[i].party = i;
            slot[i].cheater = cheater_id;
            slot[i].fd = (i == 0) ? sv0[0] : sv1[0];
            slot[i].n = n;
            slot[i].sec = sec;
            slot[i].px = &px;
            pthread_create(&th[i], NULL, triples_party_thread, &slot[i]);
        }
        for (i = 0; i < 2; i++) {
            pthread_join(th[i], NULL);
        }
        pthread_mutex_lock(&px.mu);
        px.stop = 1;
        pthread_mutex_unlock(&px.mu);
        shutdown(sv0[0], SHUT_RDWR);
        shutdown(sv1[0], SHUT_RDWR);
        pthread_join(pth, NULL);
        close(sv0[0]);
        close(sv0[1]);
        close(sv1[0]);
        close(sv1[1]);
        pthread_mutex_destroy(&px.mu);
        pthread_cond_destroy(&px.cv);

        CHECK(slot[1 - cheater_id].rc_gen == -1,
              "tinyot_triples: honest P%d accepted rushing P%d",
              1 - cheater_id, cheater_id);
    }
    printf("tinyot_triples rushing-echo proxy (P0/P1): PASS\n");
}

/* -------------------------------------------------------------------------
 * 3. Offline equality check (off_equal) rushing-echo tests
 * -------------------------------------------------------------------------
 */

typedef struct {
    int cheater;
    int rc;
    int equal_out;
} off_eq_arg_t;

static int off_eq_party(int party, tpc_net_t *net, void *arg)
{
    off_eq_arg_t *a = (off_eq_arg_t *)arg;
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    tpc_off_opts_t opts;
    tpc_off_t *o;
    uint8_t val[32];
    int rc = -1;

    memset(&opts, 0, sizeof(opts));
    opts.sec = 40U;
    opts.triple_batch = 1024U;
    o = tpc_off_new(p, (uint8_t)party, net, &opts);
    if (o == NULL) {
        a->rc = -1;
        return -1;
    }
    if (off_pool_ensure(o, 255U) != 0) {
        tpc_off_free(o);
        a->rc = -1;
        return -1;
    }

    memset(val, 0x33, sizeof(val));
    if (a->cheater) {
        /* Distinct input so true equality is 0. */
        val[0] ^= 0x01U;
    }

    if (!a->cheater) {
        a->equal_out = -1;
        rc = off_equal(o, val, &a->equal_out);
        a->rc = rc;
    } else {
        /*
         * Run the same input sharing and 255-AND tree as off_equal, then
         * flip the final bit share during opening and rush compare() by
         * echoing the honest party's commitment and opening.
         */
        uint8_t bits[256];
        tpc_abits_t w[2];
        aw_t cur[256];
        aw_t nxt[128];
        tpc_abits_t res;
        uint8_t v = 0U;
        size_t len = 256U;
        size_t k;
        uint64_t ctr;

        memset(w, 0, sizeof(w));
        memset(&res, 0, sizeof(res));
        for (k = 0U; k < 256U; k++) {
            bits[k] = (uint8_t)((val[k >> 3] >> (k & 7U)) & 1U);
        }
        if (tpc_off_input(o, 256U, bits, w) == 0) {
            int ok = 1;
            for (k = 0U; k < 256U; k++) {
                cur[k] = aw_addc(
                    o, aw_xor(aw_get(&w[0], k), aw_get(&w[1], k)), 1U);
            }
            while (len > 1U && ok) {
                size_t h = len / 2U;
                if (off_and(o, TPC_OFF_EQ, h, cur, cur + h, nxt) != 0) {
                    ok = 0;
                    break;
                }
                memcpy(cur, nxt, h * sizeof(aw_t));
                len = h;
            }
            if (ok && tpc_abits_alloc(&res, 1U) == 0) {
                /* Flip the opened share to forge v = 1 despite inequality.
                 */
                cur[0].bit ^= 1U;
                aw_put(&res, 0U, cur[0]);
                if (tpc_tinyot_open(o->bo, &res, &v) == 0) {
                    ctr = tpc_tinyot_next_coin_ctr(o->bo);
                    if (raw_coin_honest(party, net, o->pid, ctr) == 0 &&
                        rush_compare_echo(net, 1) == 0) {
                        rc = 0;
                    }
                }
            }
        }
        tpc_abits_release(&w[0]);
        tpc_abits_release(&w[1]);
        tpc_abits_release(&res);
        a->rc = rc;
    }

    tpc_off_free(o);
    return rc;
}

static void test_off_equal_rushing(void)
{
    int cheater_id;

    for (cheater_id = 0; cheater_id < 2; cheater_id++) {
        off_eq_arg_t a[2];
        int rc[2];
        int honest = 1 - cheater_id;
        memset(a, 0, sizeof(a));
        a[cheater_id].cheater = 1;
        CHECK(tinyot_run_pair(off_eq_party, &a[0], &a[1], rc) == 0,
              "off_equal rushing harness");
        CHECK(a[honest].rc == -1,
              "off_equal: honest P%d accepted rushing P%d (equal=%d)",
              honest, cheater_id, a[honest].equal_out);
    }
    printf("off_equal rushing-echo (P0/P1): PASS\n");
}

/* -------------------------------------------------------------------------
 * 4. GMW private-output MAC check (gmw_check_priv_outputs) rushing-echo
 * test
 * -------------------------------------------------------------------------
 */

typedef struct {
    int cheater;
    int rc;
    int aborted;
    uint8_t out_priv;
} gmw_rush_arg_t;

/* Build a minimal 2-wire, 0-AND-gate circuit exchanging one private bit
 * each. */
static void make_priv_swap_circuit(tpc_gmw_circuit_t *c,
                                   tpc_gmw_port_t in_p[2],
                                   tpc_gmw_port_t out_p[2],
                                   uint32_t lin_off[2],
                                   uint32_t and_off[2])
{
    memset(c, 0, sizeof(*c));
    memset(in_p, 0, 2U * sizeof(*in_p));
    memset(out_p, 0, 2U * sizeof(*out_p));
    lin_off[0] = lin_off[1] = 0U;
    and_off[0] = and_off[1] = 0U;

    strcpy(in_p[0].name, "in0");
    in_p[0].width = 1U;
    in_p[0].wire_offset = 0U;
    in_p[0].role = (int)TPC_GMW_IN_P0;

    strcpy(in_p[1].name, "in1");
    in_p[1].width = 1U;
    in_p[1].wire_offset = 1U;
    in_p[1].role = (int)TPC_GMW_IN_P1;

    strcpy(out_p[0].name, "out1");
    out_p[0].width = 1U;
    out_p[0].wire_offset = 0U;
    out_p[0].role = (int)TPC_GMW_OUT_P1;

    strcpy(out_p[1].name, "out0");
    out_p[1].width = 1U;
    out_p[1].wire_offset = 1U;
    out_p[1].role = (int)TPC_GMW_OUT_P0;

    c->num_wires = 2U;
    c->num_gates = 0U;
    c->num_and = 0U;
    c->num_xor = 0U;
    c->num_inv = 0U;
    c->and_depth = 0U;
    c->total_in_bits = 2U;
    c->total_out_bits = 2U;
    c->num_in_ports = 2U;
    c->num_out_ports = 2U;
    c->in_ports = in_p;
    c->out_ports = out_p;
    c->lin_off = lin_off;
    c->and_off = and_off;
}

static int gmw_rush_party(int party, tpc_net_t *net, void *arg)
{
    gmw_rush_arg_t *a = (gmw_rush_arg_t *)arg;
    tpc_tinyot_t *tot = tpc_tinyot_new(party, net);
    tpc_gmw_circuit_t circ;
    tpc_gmw_port_t in_p[2];
    tpc_gmw_port_t out_p[2];
    uint32_t lin_off[2];
    uint32_t and_off[2];
    uint8_t in_bit = (uint8_t)(party & 1);
    int rc = -1;

    if (tot == NULL) {
        a->rc = -1;
        return -1;
    }
    make_priv_swap_circuit(&circ, in_p, out_p, lin_off, and_off);

    if (!a->cheater) {
        tpc_gmw_t gmw;
        tpc_gmw_job_t job;
        uint8_t out_priv = 0xA5U;
        if (tpc_gmw_init(&gmw, party, net, tot, 40U) == 0) {
            memset(&job, 0, sizeof(job));
            job.circuit = &circ;
            job.n_inst = 1U;
            job.in_priv = &in_bit;
            job.out_priv = &out_priv;
            rc = tpc_gmw_eval(&gmw, &job, NULL);
            a->aborted = gmw.aborted;
            a->out_priv = out_priv;
        }
        a->rc = rc;
    } else {
        /*
         * Mirror phase 1 (1 abit + 1-byte input correction exchange), send
         * a flipped private output share, run gmw_coin honestly, then rush
         * the 32-byte MAC check by echoing the honest party's digest.
         */
        tpc_abits_t ab;
        uint8_t send_corr;
        uint8_t recv_corr = 0U;
        uint8_t bad_share;
        uint8_t recv_share = 0U;
        uint8_t pid[32];
        uint64_t ctr;
        uint8_t h_honest[32];

        memset(&ab, 0, sizeof(ab));
        if (tpc_tinyot_abits(tot, 1U, &ab) == 0) {
            send_corr = (uint8_t)((in_bit ^ ab.bit[0]) & 1U);
            if (tpc_net_exchange(net, &send_corr, 1U, &recv_corr, 1U) ==
                0) {
                /* Flip own output share so the MAC no longer verifies. */
                bad_share = (uint8_t)((in_bit ^ 1U) & 1U);
                if (tpc_net_exchange(net, &bad_share, 1U, &recv_share,
                                     1U) == 0) {
                    tpc_tinyot_pid(tot, pid);
                    ctr = tpc_tinyot_next_coin_ctr(tot);
                    if (raw_coin_honest(party, net, pid, ctr) == 0 &&
                        tpc_net_recv(net, h_honest, 32U) == 0 &&
                        tpc_net_send(net, h_honest, 32U) == 0) {
                        rc = 0;
                    }
                }
            }
        }
        tpc_abits_release(&ab);
        a->rc = rc;
    }

    tpc_tinyot_free(tot);
    return rc;
}

static void test_gmw_priv_output_rushing(void)
{
    /* First confirm the minimal 2-wire circuit passes when both are
     * honest. */
    {
        gmw_rush_arg_t a[2];
        int rc[2];
        memset(a, 0, sizeof(a));
        CHECK(tinyot_run_pair(gmw_rush_party, &a[0], &a[1], rc) == 0,
              "gmw honest swap harness");
        CHECK(a[0].rc == 0 && a[1].rc == 0 && a[0].out_priv == 1U &&
                  a[1].out_priv == 0U,
              "gmw honest swap failed (rc %d,%d; out %u,%u)", a[0].rc,
              a[1].rc, (unsigned)a[0].out_priv, (unsigned)a[1].out_priv);
    }

    /* Now test rushing echo for both P0 cheating and P1 cheating. */
    {
        int cheater_id;
        for (cheater_id = 0; cheater_id < 2; cheater_id++) {
            gmw_rush_arg_t a[2];
            int rc[2];
            int honest = 1 - cheater_id;
            memset(a, 0, sizeof(a));
            a[cheater_id].cheater = 1;
            CHECK(tinyot_run_pair(gmw_rush_party, &a[0], &a[1], rc) == 0,
                  "gmw rushing harness");
            CHECK(
                a[honest].rc == -1 && a[honest].aborted == 1,
                "gmw_check_priv_outputs: honest P%d accepted rushing P%d",
                honest, cheater_id);
        }
    }
    printf("gmw_check_priv_outputs rushing-echo (P0/P1): PASS\n");
}

/* -------------------------------------------------------------------------
 * 5. Offline coin toss (off_coin) rushing order and counter-binding tests
 * -------------------------------------------------------------------------
 */

enum { COIN_MODE_RUSH_ORDER = 0, COIN_MODE_STALE_CTR = 1 };

typedef struct {
    int mode;
    int rc_coin1;
    int rc_coin2;
    int rc_attack;
    int dead_after;
    int premature_bytes;
    uint8_t seed1[32];
    uint8_t seed2[32];
} coin_test_arg_t;

static int coin_test_party(int party, tpc_net_t *net, void *arg)
{
    coin_test_arg_t *a = (coin_test_arg_t *)arg;
    const tpc_params_t *p = tpc_params_get(TPC_LEVEL_44);
    tpc_off_opts_t opts;
    tpc_off_t *o;

    memset(&opts, 0, sizeof(opts));
    opts.sec = 40U;
    opts.triple_batch = 1024U;
    o = tpc_off_new(p, (uint8_t)party, net, &opts);
    if (o == NULL) {
        a->rc_attack = -1;
        return -1;
    }

    if (a->mode == COIN_MODE_RUSH_ORDER) {
        if (party == 1) {
            uint8_t seed[32];
            a->rc_attack = off_coin(o, seed);
            a->dead_after = tpc_off_dead(o);
        } else {
            /*
             * Rushing P0 waits 50 ms before sending its commitment to test
             * whether P1 reveals its share prematurely; then sends a
             * commitment and echoes P1's share as an invalid opening.
             */
            struct pollfd pfd;
            uint8_t com[32];
            uint8_t s1[32];
            pfd.fd = net->rx_fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            a->premature_bytes = (poll(&pfd, 1, 50) > 0) ? 1 : 0;
            memset(com, 0x42, sizeof(com));
            if (tpc_net_send(net, com, 32U) == 0 &&
                tpc_net_recv(net, s1, 32U) == 0 &&
                tpc_net_send(net, s1, 32U) == 0) {
                a->rc_attack = 0;
            } else {
                a->rc_attack = -1;
            }
        }
    } else {
        /* Two honest coins first, then P0 commits with a stale counter. */
        a->rc_coin1 = off_coin(o, a->seed1);
        a->rc_coin2 = off_coin(o, a->seed2);
        if (a->rc_coin1 == 0 && a->rc_coin2 == 0) {
            if (party == 1) {
                uint8_t seed[32];
                a->rc_attack = off_coin(o, seed);
                a->dead_after = tpc_off_dead(o);
            } else {
                uint64_t next_ctr = tpc_tinyot_next_coin_ctr(o->bo);
                uint64_t stale_ctr = next_ctr - 1ULL;
                a->rc_attack = raw_coin_honest(0, net, o->pid, stale_ctr);
            }
        }
    }

    tpc_off_free(o);
    return 0;
}

static void test_off_coin_rushing_and_counter(void)
{
    {
        coin_test_arg_t a[2];
        int rc[2];
        memset(a, 0, sizeof(a));
        a[0].mode = a[1].mode = COIN_MODE_RUSH_ORDER;
        CHECK(tinyot_run_pair(coin_test_party, &a[0], &a[1], rc) == 0,
              "off_coin rush order harness");
        CHECK(
            a[0].premature_bytes == 0,
            "off_coin: P1 revealed share before receiving P0 commitment");
        CHECK(a[1].rc_attack == -1 && a[1].dead_after == 1,
              "off_coin: honest P1 accepted forged opening");
    }
    {
        coin_test_arg_t a[2];
        int rc[2];
        memset(a, 0, sizeof(a));
        a[0].mode = a[1].mode = COIN_MODE_STALE_CTR;
        CHECK(tinyot_run_pair(coin_test_party, &a[0], &a[1], rc) == 0,
              "off_coin counter harness");
        CHECK(a[0].rc_coin1 == 0 && a[1].rc_coin1 == 0 &&
                  memcmp(a[0].seed1, a[1].seed1, 32U) == 0,
              "off_coin honest coin 1 mismatch");
        CHECK(a[0].rc_coin2 == 0 && a[1].rc_coin2 == 0 &&
                  memcmp(a[0].seed2, a[1].seed2, 32U) == 0,
              "off_coin honest coin 2 mismatch");
        CHECK(
            a[1].rc_attack == -1 && a[1].dead_after == 1,
            "off_coin: honest P1 accepted commitment with stale counter");
    }
    printf("off_coin rushing order and counter binding: PASS\n");
}

/* -------------------------------------------------------------------------
 * 6. Uniform Z_q sampler chi-square test (10^6 samples into 64 buckets)
 * -------------------------------------------------------------------------
 */

#define UNIF_SAMPLES 1000000U
#define UNIF_BUCKETS 64U

static void check_chi_square(const char *label, const uint32_t *samples,
                             size_t n)
{
    uint64_t counts[UNIF_BUCKETS];
    uint64_t bucket_size[UNIF_BUCKETS];
    size_t i;
    size_t b;
    double chi2 = 0.0;
    uint64_t lo = UINT64_MAX;
    uint64_t hi = 0ULL;

    memset(counts, 0, sizeof(counts));
    memset(bucket_size, 0, sizeof(bucket_size));

    /* Exact number of integers x in [0, q) mapping to each bucket b. */
    for (b = 0U; b < UNIF_BUCKETS; b++) {
        uint64_t start = ((uint64_t)b * (uint64_t)TPC_Q_U32 +
                          (uint64_t)UNIF_BUCKETS - 1ULL) /
                         (uint64_t)UNIF_BUCKETS;
        uint64_t end = (((uint64_t)b + 1ULL) * (uint64_t)TPC_Q_U32 +
                        (uint64_t)UNIF_BUCKETS - 1ULL) /
                       (uint64_t)UNIF_BUCKETS;
        bucket_size[b] = end - start;
    }

    for (i = 0U; i < n; i++) {
        uint32_t x = samples[i];
        size_t idx;
        if (x >= TPC_Q_U32) {
            CHECK(0, "%s: sample %zu out of range (%u >= %u)", label, i, x,
                  TPC_Q_U32);
            return;
        }
        idx = (size_t)(((uint64_t)x * (uint64_t)UNIF_BUCKETS) /
                       (uint64_t)TPC_Q_U32);
        counts[idx]++;
    }

    for (b = 0U; b < UNIF_BUCKETS; b++) {
        double expected =
            (double)n * (double)bucket_size[b] / (double)TPC_Q_U32;
        double diff = (double)counts[b] - expected;
        chi2 += (diff * diff) / expected;
        if (counts[b] < lo) {
            lo = counts[b];
        }
        if (counts[b] > hi) {
            hi = counts[b];
        }
    }

    printf(
        "  [%s] n=%zu, buckets=%u (df=63): chi2=%.2f (min=%llu, "
        "max=%llu)\n",
        label, n, UNIF_BUCKETS, chi2, (unsigned long long)lo,
        (unsigned long long)hi);
    /* For df = 63, P(chi2 < 25) < 1e-5 and P(chi2 > 115) < 7e-5. */
    CHECK(chi2 >= 25.0 && chi2 <= 115.0,
          "%s: chi-square %.2f outside [25.0, 115.0]", label, chi2);
}

static void test_q_sampler_uniformity(void)
{
    uint32_t *samples =
        (uint32_t *)malloc(UNIF_SAMPLES * sizeof(uint32_t));
    uint32_t check_det[1024];
    uint8_t seed[TPC_PRG_SEED_BYTES];
    tpc_prg_t prg;
    size_t i;

    CHECK(samples != NULL, "malloc samples");
    if (samples == NULL) {
        return;
    }

    for (i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x17U * i + 0x05U);
    }

    tpc_prg_expand_mod_q(samples, UNIF_SAMPLES, seed);
    tpc_prg_expand_mod_q(check_det, 1024U, seed);
    CHECK(memcmp(samples, check_det, sizeof(check_det)) == 0,
          "tpc_prg_expand_mod_q not deterministic");
    check_chi_square("tpc_prg_expand_mod_q", samples, UNIF_SAMPLES);

    tpc_prg_init(&prg, seed, 0x5153414D504C45ULL);
    for (i = 0U; i < UNIF_SAMPLES; i++) {
        samples[i] = (uint32_t)tpc_prg_mod_q(&prg);
    }
    tpc_prg_release(&prg);
    check_chi_square("tpc_prg_mod_q", samples, UNIF_SAMPLES);

    free(samples);
    printf("q-sampler uniformity (10^6 samples, 64 buckets): PASS\n");
}

int main(void)
{
    test_tinyot_check_rushing();
    test_tinyot_triples_rushing();
    test_off_equal_rushing();
    test_gmw_priv_output_rushing();
    test_off_coin_rushing_and_counter();
    test_q_sampler_uniformity();

    if (failures != 0) {
        printf("test_rushing: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_rushing: all checks passed\n");
    return 0;
}
