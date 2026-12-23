/*
 * Authenticated bits and AND triples: bucket sizes, correctness of the
 * shares and of the MAC relations on both sides, authenticated opening,
 * and aborts when one party deviates during generation or opening.
 */

#ifdef __linux__
#    define _DEFAULT_SOURCE
#endif

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#ifdef __linux__
#    include <sys/mman.h>
#endif
#include <unistd.h>

#include "bool/tinyot.h"
#include "prg.h"
#include "testing.h"
#include "tinyot_pair.h"

enum { MODE_HONEST, MODE_GEN_FAULT, MODE_OPEN_SHARE, MODE_OPEN_MAC };

typedef struct {
    int mode;
    int cheater;
    size_t n;
    size_t n_abits;
    unsigned sec;
    tpc_tinyot_fault_t fault;
    size_t fault_index;
    /* outputs */
    tpc_gf128_t delta;
    tpc_abits_t abits;
    tpc_triples_t tr;
    uint8_t *open_a;
    uint8_t *open_c;
    int rc_new, rc_abits, rc_gen, rc_open, rc_check;
} job_t;

static int failures = 0;

#define CHECK(cond, ...)                  \
    do {                                  \
        if (!(cond)) {                    \
            printf("FAIL: " __VA_ARGS__); \
            printf("\n");                 \
            failures++;                   \
        }                                 \
    } while (0)

static int party_main(int party, tpc_net_t *net, void *arg)
{
    job_t *j = (job_t *)arg;
    tpc_tinyot_t *ctx = tpc_tinyot_new(party, net);
    (void)party;
    j->rc_new = ctx != NULL ? 0 : -1;
    if (ctx == NULL) {
        return -1;
    }
    tpc_tinyot_delta(ctx, &j->delta);
    if (j->n_abits > 0) {
        j->rc_abits = tpc_tinyot_abits(ctx, j->n_abits, &j->abits);
    }
    if (j->mode == MODE_GEN_FAULT && j->cheater) {
        tpc_tinyot_inject_fault(ctx, j->fault, j->fault_index);
    }
    j->rc_gen = tpc_tinyot_triples(ctx, j->n, j->sec, &j->tr);
    if (j->rc_gen == 0 && j->mode != MODE_GEN_FAULT) {
        const size_t i = j->fault_index % j->n;
        if (j->cheater && j->mode == MODE_OPEN_SHARE) {
            j->tr.c.bit[i] ^= 1U;
        }
        if (j->cheater && j->mode == MODE_OPEN_MAC) {
            j->tr.c.mac[i].w[1] ^= 1U << 7;
        }
        j->open_a = (uint8_t *)malloc(j->n);
        j->open_c = (uint8_t *)malloc(j->n);
        j->rc_open = tpc_tinyot_open(ctx, &j->tr.a, j->open_a);
        if (j->rc_open == 0) {
            j->rc_open = tpc_tinyot_open(ctx, &j->tr.c, j->open_c);
        }
        if (j->rc_open == 0) {
            j->rc_check = tpc_tinyot_check(ctx);
        }
    }
    tpc_tinyot_free(ctx);
    return 0;
}

static int gf_eq(const tpc_gf128_t *a, const tpc_gf128_t *b)
{
    return a->w[0] == b->w[0] && a->w[1] == b->w[1];
}

/* mac of party p's share == peer key XOR share * peer Delta. */
static size_t mac_errors(const tpc_abits_t *x0, const tpc_abits_t *x1,
                         const tpc_gf128_t *d0, const tpc_gf128_t *d1)
{
    size_t bad = 0;
    size_t i;
    for (i = 0; i < x0->n; i++) {
        tpc_gf128_t e0 = x1->key[i];
        tpc_gf128_t e1 = x0->key[i];
        if (x0->bit[i]) {
            e0.w[0] ^= d1->w[0];
            e0.w[1] ^= d1->w[1];
        }
        if (x1->bit[i]) {
            e1.w[0] ^= d0->w[0];
            e1.w[1] ^= d0->w[1];
        }
        bad += !gf_eq(&x0->mac[i], &e0);
        bad += !gf_eq(&x1->mac[i], &e1);
    }
    return bad;
}

static void job_free(job_t *j)
{
    tpc_abits_release(&j->abits);
    tpc_triples_release(&j->tr);
    free(j->open_a);
    free(j->open_c);
}

static void run_jobs(job_t j[2])
{
    int rc[2];
    if (tinyot_run_pair(party_main, &j[0], &j[1], rc) != 0) {
        CHECK(0, "could not start the party threads");
    }
}

static void test_bucket_sizes(void)
{
    const int b40 = tpc_tinyot_bucket_size(40, (size_t)1 << 20);
    const int b64 = tpc_tinyot_bucket_size(64, (size_t)1 << 20);
    printf("bucket size at n = 2^20: s = 40 -> B = %d, s = 64 -> B = %d\n",
           b40, b64);
    CHECK(b40 == 3, "bucket size for s = 40 is %d", b40);
    CHECK(b64 == 4, "bucket size for s = 64 is %d", b64);
    CHECK(tpc_tinyot_bucket_size(40, 1000) > 3,
          "small batches need B > 3");
    CHECK(tpc_tinyot_bucket_size(40, 0) == -1, "n = 0 is rejected");
}

static void test_honest(void)
{
    job_t j[2];
    size_t i, ones = 0;
    memset(j, 0, sizeof(j));
    for (i = 0; i < 2; i++) {
        j[i].mode = MODE_HONEST;
        j[i].n = 1U << 14;
        j[i].n_abits = 10000;
        j[i].sec = 40;
    }
    run_jobs(j);
    CHECK(j[0].rc_new == 0 && j[1].rc_new == 0, "setup failed");
    CHECK(j[0].rc_abits == 0 && j[1].rc_abits == 0, "abits failed");
    CHECK(j[0].rc_gen == 0 && j[1].rc_gen == 0,
          "triple generation failed");
    if (failures != 0) {
        return;
    }
    CHECK((j[0].delta.w[0] & 1U) && (j[1].delta.w[0] & 1U),
          "Delta must have LSB 1");
    CHECK(!gf_eq(&j[0].delta, &j[1].delta), "Deltas must differ");
    CHECK(mac_errors(&j[0].abits, &j[1].abits, &j[0].delta, &j[1].delta) ==
              0,
          "abits MAC relations");
    CHECK(
        mac_errors(&j[0].tr.a, &j[1].tr.a, &j[0].delta, &j[1].delta) == 0,
        "triple a MAC relations");
    CHECK(
        mac_errors(&j[0].tr.b, &j[1].tr.b, &j[0].delta, &j[1].delta) == 0,
        "triple b MAC relations");
    CHECK(
        mac_errors(&j[0].tr.c, &j[1].tr.c, &j[0].delta, &j[1].delta) == 0,
        "triple c MAC relations");
    {
        size_t bad = 0;
        for (i = 0; i < j[0].n; i++) {
            const unsigned a = j[0].tr.a.bit[i] ^ j[1].tr.a.bit[i];
            const unsigned b = j[0].tr.b.bit[i] ^ j[1].tr.b.bit[i];
            const unsigned c = j[0].tr.c.bit[i] ^ j[1].tr.c.bit[i];
            bad += c != (a & b);
            ones += a & b;
        }
        CHECK(bad == 0, "%zu triples with c != a AND b", bad);
        CHECK(ones > j[0].n / 8 && ones < 3 * j[0].n / 8,
              "c = 1 in %zu of %zu triples", ones, j[0].n);
    }
    CHECK(j[0].rc_open == 0 && j[1].rc_open == 0, "opening failed");
    CHECK(j[0].rc_check == 0 && j[1].rc_check == 0,
          "MAC check of honest openings failed");
    if (j[0].rc_open == 0 && j[1].rc_open == 0) {
        size_t bad = 0;
        for (i = 0; i < j[0].n; i++) {
            bad += j[0].open_a[i] != (j[0].tr.a.bit[i] ^ j[1].tr.a.bit[i]);
            bad += j[1].open_c[i] != (j[0].tr.c.bit[i] ^ j[1].tr.c.bit[i]);
        }
        CHECK(bad == 0, "opened values differ from the shares");
    }
    printf(
        "honest run: %zu abits and %zu triples (B = %d) verified on both "
        "sides\n",
        j[0].n_abits, j[0].n, tpc_tinyot_bucket_size(j[0].sec, j[0].n));
    job_free(&j[0]);
    job_free(&j[1]);
}

static void test_cheat(int mode, tpc_tinyot_fault_t fault, int cheater,
                       size_t index, const char *what)
{
    job_t j[2];
    int i;
    memset(j, 0, sizeof(j));
    for (i = 0; i < 2; i++) {
        j[i].mode = mode;
        j[i].cheater = i == cheater;
        j[i].n = 1U << 12;
        j[i].sec = 40;
        j[i].fault = fault;
        j[i].fault_index = index;
    }
    run_jobs(j);
    CHECK(j[0].rc_new == 0 && j[1].rc_new == 0, "setup failed (%s)", what);
    if (mode == MODE_GEN_FAULT) {
        CHECK(j[0].rc_gen != 0 && j[1].rc_gen != 0,
              "%s: generation did not abort (rc %d, %d)", what,
              j[0].rc_gen, j[1].rc_gen);
    } else {
        CHECK(j[0].rc_gen == 0 && j[1].rc_gen == 0,
              "%s: generation failed", what);
        CHECK(j[1 - cheater].rc_check != 0,
              "%s: honest party accepted the opening", what);
    }
    printf("cheating party %d, %s: aborted (rc %d, %d)\n", cheater, what,
           mode == MODE_GEN_FAULT ? j[0].rc_gen : j[0].rc_check,
           mode == MODE_GEN_FAULT ? j[1].rc_gen : j[1].rc_check);
    job_free(&j[0]);
    job_free(&j[1]);
}

/*
 * Wire-recording proxy for TinyOT MAC check regression tests: relays all
 * bytes between P0 and P1 while recording every byte sent by each party
 * once recording is armed (after setup).
 */
typedef struct {
    int fd_side[2];
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int setup_done;
    int record_on;
    uint8_t *sent[2];
    size_t len[2];
    size_t cap[2];
} tap_proxy_t;

static int tap_append(tap_proxy_t *px, int side, const uint8_t *data,
                      size_t n)
{
    if (px->len[side] + n > px->cap[side]) {
        size_t ncap = (px->cap[side] == 0U) ? 4096U : px->cap[side] * 2U;
        uint8_t *nb;
        while (ncap < px->len[side] + n) {
            ncap *= 2U;
        }
        nb = (uint8_t *)realloc(px->sent[side], ncap);
        if (nb == NULL) {
            return -1;
        }
        px->sent[side] = nb;
        px->cap[side] = ncap;
    }
    memcpy(px->sent[side] + px->len[side], data, n);
    px->len[side] += n;
    return 0;
}

static int tap_write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void *tap_proxy_main(void *arg)
{
    tap_proxy_t *px = (tap_proxy_t *)arg;
    struct pollfd pfds[2];
    uint8_t buf[4096];
    int open_cnt = 2;

    pfds[0].fd = px->fd_side[0];
    pfds[0].events = POLLIN;
    pfds[1].fd = px->fd_side[1];
    pfds[1].events = POLLIN;

    while (open_cnt > 0) {
        int prc;
        int i;
        pthread_mutex_lock(&px->mu);
        if (!px->record_on && px->setup_done == 2) {
            px->record_on = 1;
            pthread_cond_broadcast(&px->cv);
        }
        pthread_mutex_unlock(&px->mu);

        prc = poll(pfds, 2, 5);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }
        for (i = 0; i < 2; i++) {
            if (pfds[i].fd < 0) {
                continue;
            }
            if (pfds[i].revents & POLLIN) {
                ssize_t n = read(pfds[i].fd, buf, sizeof(buf));
                if (n <= 0) {
                    pfds[i].fd = -1;
                    open_cnt--;
                    if (pfds[1 - i].fd >= 0) {
                        shutdown(pfds[1 - i].fd, SHUT_WR);
                    }
                    continue;
                }
                pthread_mutex_lock(&px->mu);
                if (px->record_on) {
                    (void)tap_append(px, i, buf, (size_t)n);
                }
                pthread_mutex_unlock(&px->mu);
                if (tap_write_all(px->fd_side[1 - i], buf, (size_t)n) !=
                    0) {
                    return NULL;
                }
            } else if (pfds[i].revents & (POLLHUP | POLLERR)) {
                pfds[i].fd = -1;
                open_cnt--;
                if (pfds[1 - i].fd >= 0) {
                    shutdown(pfds[1 - i].fd, SHUT_WR);
                }
            }
        }
    }
    return NULL;
}

typedef struct {
    int party;
    int fd;
    int inject_fault;
    size_t n;
    tap_proxy_t *px;
    int rc_new;
    int rc_gen;
    int rc_open;
    int rc_check;
    int has_t;
    uint8_t pid[32];
    uint8_t check_t[16];
} chk_slot_t;

static void *chk_party_thread(void *arg)
{
    chk_slot_t *s = (chk_slot_t *)arg;
    tpc_net_t net;
    tpc_tinyot_t *ctx;
    tpc_triples_t tr;

    memset(&net, 0, sizeof(net));
    net.rx_fd = s->fd;
    net.tx_fd = s->fd;
    net.party_id = (uint8_t)s->party;
    net.separate_fds = 0;

    ctx = tpc_tinyot_new(s->party, &net);
    s->rc_new = (ctx != NULL) ? 0 : -1;
    if (ctx == NULL) {
        shutdown(s->fd, SHUT_RDWR);
        return NULL;
    }
    tpc_tinyot_pid(ctx, s->pid);

    /* Wait until both parties finish setup so recording starts cleanly. */
    pthread_mutex_lock(&s->px->mu);
    s->px->setup_done++;
    while (!s->px->record_on) {
        pthread_cond_wait(&s->px->cv, &s->px->mu);
    }
    pthread_mutex_unlock(&s->px->mu);

    if (s->inject_fault) {
        tpc_tinyot_inject_fault(ctx, TPC_TINYOT_FAULT_MAC, 0U);
    }
    s->rc_gen = tpc_tinyot_triples(ctx, s->n, 40U, &tr);
    s->has_t = tpc_test_tinyot_last_check_value(ctx, s->check_t);

    if (s->rc_gen == 0 && !s->inject_fault) {
        uint8_t *opened = (uint8_t *)malloc(s->n);
        if (opened != NULL) {
            s->rc_open = tpc_tinyot_open(ctx, &tr.a, opened);
            if (s->rc_open == 0) {
                s->rc_check = tpc_tinyot_check(ctx);
                s->has_t =
                    tpc_test_tinyot_last_check_value(ctx, s->check_t);
            }
            free(opened);
        }
    }

    tpc_triples_release(&tr);
    tpc_tinyot_free(ctx);
    shutdown(s->fd, SHUT_WR);
    return NULL;
}

static int contains_subseq(const uint8_t *hay, size_t hlen,
                           const uint8_t *needle, size_t nlen)
{
    size_t i;
    if (nlen == 0U || hlen < nlen) {
        return 0;
    }
    for (i = 0U; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static void put_le64_u(uint8_t out[8], uint64_t v)
{
    unsigned int i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

/*
 * Regression test for TinyOT compare():
 *   - Fault-injected run (for both cheater=0 and cheater=1): check aborts,
 *     honest party's raw 16-byte check value t does not appear anywhere in
 *     its sent transcript, and the final 80 bytes sent during compare()
 *     match (com(salt, H(t)), salt, H(t)).
 *   - Honest run: both parties pass triples() and check(), agree on t, and
 *     neither sends raw t on the wire.
 */
static void test_compare_hides_raw_t(int cheater_id)
{
    int sv0[2];
    int sv1[2];
    tap_proxy_t px;
    chk_slot_t slot[2];
    pthread_t pth;
    pthread_t th[2];
    int i;
    int honest = (cheater_id >= 0) ? (1 - cheater_id) : 0;

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv0) != 0 ||
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv1) != 0) {
        CHECK(0, "socketpair failed");
        return;
    }

    memset(&px, 0, sizeof(px));
    px.fd_side[0] = sv0[1];
    px.fd_side[1] = sv1[1];
    pthread_mutex_init(&px.mu, NULL);
    pthread_cond_init(&px.cv, NULL);

    pthread_create(&pth, NULL, tap_proxy_main, &px);
    for (i = 0; i < 2; i++) {
        memset(&slot[i], 0, sizeof(slot[i]));
        slot[i].party = i;
        slot[i].fd = (i == 0) ? sv0[0] : sv1[0];
        slot[i].inject_fault = (i == cheater_id) ? 1 : 0;
        slot[i].n = 32U;
        slot[i].px = &px;
        pthread_create(&th[i], NULL, chk_party_thread, &slot[i]);
    }
    for (i = 0; i < 2; i++) {
        pthread_join(th[i], NULL);
        close(slot[i].fd);
    }
    pthread_join(pth, NULL);
    close(sv0[1]);
    close(sv1[1]);
    pthread_cond_destroy(&px.cv);
    pthread_mutex_destroy(&px.mu);

    CHECK(slot[0].rc_new == 0 && slot[1].rc_new == 0,
          "compare regression: setup failed");
    CHECK(slot[0].has_t == 1 && slot[1].has_t == 1,
          "compare regression: raw check value t was not recorded");

    if (cheater_id >= 0) {
        const uint8_t *tx = px.sent[honest];
        size_t txlen = px.len[honest];
        uint8_t din[1 + 32 + 8 + 16];
        uint8_t d_exp[32];
        uint8_t cin[1 + 32 + 8 + 1 + 16 + 32];
        uint8_t com_exp[32];
        uint8_t zeros[16];

        memset(zeros, 0, sizeof(zeros));
        CHECK(slot[honest].rc_gen != 0 && slot[cheater_id].rc_gen != 0,
              "compare regression (cheater %d): check did not abort",
              cheater_id);
        CHECK(memcmp(slot[honest].check_t, zeros, 16U) != 0,
              "compare regression (cheater %d): honest t is zero",
              cheater_id);
        CHECK(memcmp(slot[0].check_t, slot[1].check_t, 16U) != 0,
              "compare regression (cheater %d): check values unexpectedly "
              "equal",
              cheater_id);
        CHECK(txlen >= 80U,
              "compare regression (cheater %d): short transcript (%zu B)",
              cheater_id, txlen);
        CHECK(!contains_subseq(tx, txlen, slot[honest].check_t, 16U),
              "compare regression (cheater %d): raw check value t leaked "
              "into honest party transcript",
              cheater_id);

        /* Verify the last 80 bytes sent by the honest party are
         * com(32) || salt(16) || digest(32) for chk_ctr = 0. */
        if (txlen >= 80U) {
            const uint8_t *com_sent = tx + txlen - 80U;
            const uint8_t *salt_sent = tx + txlen - 48U;
            const uint8_t *dig_sent = tx + txlen - 32U;
            din[0] = TPC_TAG_CHK_DIG;
            memcpy(din + 1, slot[honest].pid, 32U);
            put_le64_u(din + 33, 0ULL);
            memcpy(din + 41, slot[honest].check_t, 16U);
            tpc_shake256(d_exp, 32U, din, sizeof(din));
            CHECK(memcmp(dig_sent, d_exp, 32U) == 0,
                  "compare regression (cheater %d): opened digest != "
                  "SHAKE256(CHK_DIG || pid || ctr || t)",
                  cheater_id);

            cin[0] = (honest == 0) ? TPC_TAG_CHK_COM_0 : TPC_TAG_CHK_COM_1;
            memcpy(cin + 1, slot[honest].pid, 32U);
            put_le64_u(cin + 33, 0ULL);
            cin[41] = (uint8_t)honest;
            memcpy(cin + 42, salt_sent, 16U);
            memcpy(cin + 58, d_exp, 32U);
            tpc_shake256(com_exp, 32U, cin, sizeof(cin));
            CHECK(memcmp(com_sent, com_exp, 32U) == 0,
                  "compare regression (cheater %d): commitment != "
                  "SHAKE256(CHK_COM || pid || ctr || role || salt || d)",
                  cheater_id);
        }
        printf(
            "compare regression (cheater P%d): aborted; raw t absent "
            "from %zu B honest transcript; (com, salt, H(t)) verified\n",
            cheater_id, txlen);
    } else {
        CHECK(slot[0].rc_gen == 0 && slot[1].rc_gen == 0,
              "compare regression (honest): triples failed");
        CHECK(slot[0].rc_open == 0 && slot[1].rc_open == 0,
              "compare regression (honest): open failed");
        CHECK(slot[0].rc_check == 0 && slot[1].rc_check == 0,
              "compare regression (honest): MAC check failed");
        CHECK(memcmp(slot[0].check_t, slot[1].check_t, 16U) == 0,
              "compare regression (honest): check values differ");
        CHECK(!contains_subseq(px.sent[0], px.len[0], slot[0].check_t,
                               16U) &&
                  !contains_subseq(px.sent[1], px.len[1], slot[1].check_t,
                                   16U),
              "compare regression (honest): raw check value t appeared on "
              "wire");
        printf(
            "compare regression (honest): triples and check passed; "
            "raw t absent from both transcripts (%zu B, %zu B)\n",
            px.len[0], px.len[1]);
    }

    free(px.sent[0]);
    free(px.sent[1]);
}

typedef struct {
    size_t n;
    int rc;
    tpc_gf128_t delta;
    uint8_t choice[96];
    tpc_gf128_t k0[96];
    tpc_gf128_t k1[96];
    tpc_gf128_t rk[96];
} base_rot_job_t;

static int base_rot_worker(int party, tpc_net_t *net, void *arg)
{
    base_rot_job_t *j = (base_rot_job_t *)arg;
    tpc_tinyot_t *ctx = tpc_tinyot_new(party, net);
    j->rc = -1;
    if (ctx == NULL) {
        return -1;
    }
    tpc_tinyot_delta(ctx, &j->delta);
    j->rc = tpc_tinyot_base_rot(ctx, j->n, j->choice, j->k0, j->k1, j->rk);
    tpc_tinyot_free(ctx);
    return j->rc;
}

static tpc_gf128_t gf_xor_val(tpc_gf128_t a, tpc_gf128_t b)
{
    tpc_gf128_t r;
    r.w[0] = a.w[0] ^ b.w[0];
    r.w[1] = a.w[1] ^ b.w[1];
    return r;
}

static void test_base_rot(size_t n)
{
    base_rot_job_t j[2];
    int rc[2];
    size_t i;

    memset(j, 0, sizeof(j));
    j[0].n = n;
    j[1].n = n;
    CHECK(tinyot_run_pair(base_rot_worker, &j[0], &j[1], rc) == 0,
          "base_rot(%zu): tinyot_run_pair", n);
    CHECK(j[0].rc == 0 && j[1].rc == 0, "base_rot(%zu): rc (%d, %d)", n,
          j[0].rc, j[1].rc);
    if (j[0].rc == 0 && j[1].rc == 0) {
        int bad_match = 0;
        int matched_delta = 0;
        int same_diff = 1;
        tpc_gf128_t d0_ref = gf_xor_val(j[0].k0[0], j[0].k1[0]);
        for (i = 0U; i < n; i++) {
            const tpc_gf128_t *exp0 =
                j[0].choice[i] ? &j[1].k1[i] : &j[1].k0[i];
            const tpc_gf128_t *exp1 =
                j[1].choice[i] ? &j[0].k1[i] : &j[0].k0[i];
            tpc_gf128_t d0 = gf_xor_val(j[0].k0[i], j[0].k1[i]);
            tpc_gf128_t d1 = gf_xor_val(j[1].k0[i], j[1].k1[i]);
            if (j[0].choice[i] > 1U || j[1].choice[i] > 1U ||
                !gf_eq(&j[0].rk[i], exp0) || !gf_eq(&j[1].rk[i], exp1)) {
                bad_match++;
            }
            if (gf_eq(&d0, &j[0].delta) || gf_eq(&d1, &j[1].delta)) {
                matched_delta++;
            }
            if (!gf_eq(&d0, &d0_ref)) {
                same_diff = 0;
            }
        }
        CHECK(bad_match == 0, "base_rot(%zu): %d mismatched OT keys", n,
              bad_match);
        CHECK(matched_delta == 0,
              "base_rot(%zu): %d OT pairs correlated with bit Delta", n,
              matched_delta);
        CHECK(!same_diff,
              "base_rot(%zu): OT pairs share constant difference", n);
        printf("base_rot(%zu): ok (independent of bit Delta)\n", n);
    }
}

static void hash_abits(tpc_shake256_t *st, const tpc_abits_t *x)
{
    tpc_shake256_absorb(st, x->bit, x->n);
    tpc_shake256_absorb(st, (const uint8_t *)x->mac,
                        x->n * sizeof(*x->mac));
    tpc_shake256_absorb(st, (const uint8_t *)x->key,
                        x->n * sizeof(*x->key));
}

static void hash_triples(uint8_t out[32], const tpc_triples_t *t)
{
    tpc_shake256_t st;
    tpc_shake256_init(&st);
    hash_abits(&st, &t->a);
    hash_abits(&st, &t->b);
    hash_abits(&st, &t->c);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, 32U);
    tpc_shake256_release(&st);
}

typedef struct {
    size_t n;
    unsigned sec;
    int rc_new;
    int rc_old;
    int rc_new_path;
    tpc_test_tinyot_transcript_t t_old;
    tpc_test_tinyot_transcript_t t_new;
    uint8_t out_old[32];
    uint8_t out_new[32];
} transcript_job_t;

static int transcript_worker(int party, tpc_net_t *net, void *arg)
{
    transcript_job_t *j = (transcript_job_t *)arg;
    tpc_tinyot_t *ctx = tpc_tinyot_new(party, net);
    tpc_test_tinyot_snap_t *snap = NULL;
    tpc_triples_t tr;

    j->rc_new = (ctx != NULL) ? 0 : -1;
    j->rc_old = -1;
    j->rc_new_path = -1;
    if (ctx == NULL) {
        return -1;
    }

    snap = tpc_test_tinyot_snapshot(ctx);
    if (snap == NULL) {
        tpc_tinyot_free(ctx);
        return -1;
    }

    /* Run 1: baseline non-streaming path (kCotChunk = 65536). */
    tpc_test_tinyot_set_force_non_streaming(ctx, 1);
    tpc_test_tinyot_transcript_begin(ctx);
    j->rc_old = tpc_tinyot_triples(ctx, j->n, j->sec, &tr);
    tpc_test_tinyot_transcript_end(ctx, &j->t_old);
    if (j->rc_old == 0) {
        hash_triples(j->out_old, &tr);
        tpc_triples_release(&tr);
    }

    /* Restore exact post-setup state and run the streaming replay path. */
    tpc_test_tinyot_restore(ctx, snap);
    tpc_test_tinyot_set_force_non_streaming(ctx, 0);
    tpc_test_tinyot_transcript_begin(ctx);
    j->rc_new_path = tpc_tinyot_triples(ctx, j->n, j->sec, &tr);
    tpc_test_tinyot_transcript_end(ctx, &j->t_new);
    if (j->rc_new_path == 0) {
        hash_triples(j->out_new, &tr);
        tpc_triples_release(&tr);
    }

    tpc_test_tinyot_snapshot_free(snap);
    tpc_tinyot_free(ctx);
    return (j->rc_old == 0 && j->rc_new_path == 0) ? 0 : -1;
}

static void test_transcript_equivalence(size_t n, unsigned sec,
                                        unsigned min_ferret_rounds)
{
    transcript_job_t j[2];
    int rc[2];
    int bsz = tpc_tinyot_bucket_size(sec, n);
    size_t mr;
    int p;
    const char *ferret_env = getenv("TPC_FERRET");
    int is_b12 = (ferret_env == NULL || strcmp(ferret_env, "b12") == 0);

    CHECK(bsz > 0, "transcript(%zu, s=%u): invalid bucket size", n, sec);
    if (bsz <= 0) {
        return;
    }
    mr = (size_t)bsz * (size_t)bsz * n + (size_t)bsz;

    memset(j, 0, sizeof(j));
    for (p = 0; p < 2; p++) {
        j[p].n = n;
        j[p].sec = sec;
    }
    CHECK(tinyot_run_pair(transcript_worker, &j[0], &j[1], rc) == 0,
          "transcript(%zu, s=%u): tinyot_run_pair", n, sec);
    CHECK(j[0].rc_new == 0 && j[1].rc_new == 0,
          "transcript(%zu, s=%u): setup failed", n, sec);
    CHECK(j[0].rc_old == 0 && j[1].rc_old == 0,
          "transcript(%zu, s=%u): baseline non-streaming triples failed",
          n, sec);
    CHECK(j[0].rc_new_path == 0 && j[1].rc_new_path == 0,
          "transcript(%zu, s=%u): streaming replay triples failed", n,
          sec);
    if (j[0].rc_old != 0 || j[1].rc_old != 0 || j[0].rc_new_path != 0 ||
        j[1].rc_new_path != 0) {
        return;
    }

    for (p = 0; p < 2; p++) {
        CHECK(j[p].t_old.tx_bytes > 0U && j[p].t_old.rx_bytes > 0U &&
                  j[p].t_old.events > 0U,
              "transcript(%zu, s=%u) P%d: empty recording", n, sec, p);
        CHECK(j[p].t_old.tx_bytes == j[p].t_new.tx_bytes,
              "transcript(%zu, s=%u) P%d: tx_bytes differ (%llu vs %llu)",
              n, sec, p, (unsigned long long)j[p].t_old.tx_bytes,
              (unsigned long long)j[p].t_new.tx_bytes);
        CHECK(j[p].t_old.rx_bytes == j[p].t_new.rx_bytes,
              "transcript(%zu, s=%u) P%d: rx_bytes differ (%llu vs %llu)",
              n, sec, p, (unsigned long long)j[p].t_old.rx_bytes,
              (unsigned long long)j[p].t_new.rx_bytes);
        CHECK(j[p].t_old.events == j[p].t_new.events,
              "transcript(%zu, s=%u) P%d: event count differs (%llu vs "
              "%llu)",
              n, sec, p, (unsigned long long)j[p].t_old.events,
              (unsigned long long)j[p].t_new.events);
        CHECK(j[p].t_old.io_rounds == j[p].t_new.io_rounds,
              "transcript(%zu, s=%u) P%d: io_rounds differ (%llu vs %llu)",
              n, sec, p, (unsigned long long)j[p].t_old.io_rounds,
              (unsigned long long)j[p].t_new.io_rounds);
        CHECK(j[p].t_old.ferret_rounds_send ==
                      j[p].t_new.ferret_rounds_send &&
                  j[p].t_old.ferret_rounds_recv ==
                      j[p].t_new.ferret_rounds_recv,
              "transcript(%zu, s=%u) P%d: ferret round counts differ", n,
              sec, p);
        if (min_ferret_rounds > 0U && is_b12) {
            CHECK(j[p].t_new.ferret_rounds_send >= min_ferret_rounds &&
                      j[p].t_new.ferret_rounds_recv >= min_ferret_rounds,
                  "transcript(%zu, s=%u) P%d: expected >= %u Ferret "
                  "rounds (got send=%llu recv=%llu)",
                  n, sec, p, min_ferret_rounds,
                  (unsigned long long)j[p].t_new.ferret_rounds_send,
                  (unsigned long long)j[p].t_new.ferret_rounds_recv);
        }
        CHECK(memcmp(j[p].t_old.tx_digest, j[p].t_new.tx_digest, 32U) == 0,
              "transcript(%zu, s=%u) P%d: tx_digest mismatch", n, sec, p);
        CHECK(memcmp(j[p].t_old.rx_digest, j[p].t_new.rx_digest, 32U) == 0,
              "transcript(%zu, s=%u) P%d: rx_digest mismatch", n, sec, p);
        CHECK(memcmp(j[p].t_old.ordered_digest, j[p].t_new.ordered_digest,
                     32U) == 0,
              "transcript(%zu, s=%u) P%d: ordered_digest mismatch", n, sec,
              p);
        CHECK(memcmp(j[p].t_old.fs_digest, j[p].t_new.fs_digest, 16U) == 0,
              "transcript(%zu, s=%u) P%d: IOChannel FS digest mismatch", n,
              sec, p);
        CHECK(memcmp(j[p].out_old, j[p].out_new, 32U) == 0,
              "transcript(%zu, s=%u) P%d: output triples mismatch", n, sec,
              p);
    }
    CHECK(
        memcmp(j[0].t_new.tx_digest, j[1].t_new.rx_digest, 32U) == 0 &&
            memcmp(j[0].t_new.rx_digest, j[1].t_new.tx_digest, 32U) == 0 &&
            memcmp(j[0].t_new.fs_digest, j[1].t_new.fs_digest, 16U) == 0,
        "transcript(%zu, s=%u): cross-party digest mismatch", n, sec);

    printf(
        "transcript equivalence (n=%zu, s=%u, B=%d, 3mr=%zu): exact match "
        "(tx=%llu B, rx=%llu B, events=%llu, ferret_rounds=%llu/%llu)\n",
        n, sec, bsz, 3U * mr, (unsigned long long)j[0].t_new.tx_bytes,
        (unsigned long long)j[0].t_new.rx_bytes,
        (unsigned long long)j[0].t_new.events,
        (unsigned long long)j[0].t_new.ferret_rounds_send,
        (unsigned long long)j[0].t_new.ferret_rounds_recv);
}

/*
 * Regression test for boundary-tree leftover COTs after a streamed
 * tpc_tinyot_triples() call: the final Ferret tree straddles the end of
 * the Pass-1 window and must run the full LPN kernel so leftover COTs
 * buffered inside Ferret remain valid for subsequent calls.
 */
typedef struct {
    size_t n1;
    unsigned sec1;
    size_t n_abits;
    size_t n2;
    unsigned sec2;
    tpc_gf128_t delta;
    int rc_new;
    int rc_old_tr1;
    int rc_old_ab;
    int rc_old_tr2;
    int rc_new_tr1;
    int rc_new_ab;
    int rc_new_tr2;
    uint64_t ab_refills_delta;
    tpc_test_tinyot_transcript_t t_old;
    tpc_test_tinyot_transcript_t t_new;
    uint8_t out_old[32];
    uint8_t out_new[32];
    tpc_abits_t ab_new;
    tpc_triples_t tr2_new;
} leftovers_job_t;

static int leftovers_worker(int party, tpc_net_t *net, void *arg)
{
    leftovers_job_t *j = (leftovers_job_t *)arg;
    tpc_tinyot_t *ctx = tpc_tinyot_new(party, net);
    tpc_test_tinyot_snap_t *snap = NULL;
    tpc_triples_t tr1;
    tpc_triples_t tr2;
    tpc_abits_t ab;
    tpc_tinyot_stats_t st1;
    tpc_tinyot_stats_t st2;
    tpc_shake256_t hst;

    j->rc_new = (ctx != NULL) ? 0 : -1;
    j->rc_old_tr1 = j->rc_old_ab = j->rc_old_tr2 = -1;
    j->rc_new_tr1 = j->rc_new_ab = j->rc_new_tr2 = -1;
    if (ctx == NULL) {
        return -1;
    }
    tpc_tinyot_delta(ctx, &j->delta);

    snap = tpc_test_tinyot_snapshot(ctx);
    if (snap == NULL) {
        tpc_tinyot_free(ctx);
        return -1;
    }

    /* Run 1: baseline non-streaming path followed by leftover consumers.
     */
    memset(&tr1, 0, sizeof(tr1));
    memset(&tr2, 0, sizeof(tr2));
    memset(&ab, 0, sizeof(ab));
    tpc_test_tinyot_set_force_non_streaming(ctx, 1);
    tpc_test_tinyot_transcript_begin(ctx);
    j->rc_old_tr1 = tpc_tinyot_triples(ctx, j->n1, j->sec1, &tr1);
    if (j->rc_old_tr1 == 0) {
        j->rc_old_ab = tpc_tinyot_abits(ctx, j->n_abits, &ab);
    }
    if (j->rc_old_ab == 0) {
        j->rc_old_tr2 = tpc_tinyot_triples(ctx, j->n2, j->sec2, &tr2);
    }
    tpc_test_tinyot_transcript_end(ctx, &j->t_old);
    if (j->rc_old_tr1 == 0 && j->rc_old_ab == 0 && j->rc_old_tr2 == 0) {
        tpc_shake256_init(&hst);
        hash_abits(&hst, &tr1.a);
        hash_abits(&hst, &tr1.b);
        hash_abits(&hst, &tr1.c);
        hash_abits(&hst, &ab);
        hash_abits(&hst, &tr2.a);
        hash_abits(&hst, &tr2.b);
        hash_abits(&hst, &tr2.c);
        tpc_shake256_finalize(&hst);
        tpc_shake256_squeeze(&hst, j->out_old, 32U);
        tpc_shake256_release(&hst);
    }
    tpc_triples_release(&tr1);
    tpc_abits_release(&ab);
    tpc_triples_release(&tr2);

    /* Run 2: streaming replay path followed by the same leftover
     * consumers. */
    memset(&tr1, 0, sizeof(tr1));
    tpc_test_tinyot_restore(ctx, snap);
    tpc_test_tinyot_set_force_non_streaming(ctx, 0);
    tpc_test_tinyot_transcript_begin(ctx);
    j->rc_new_tr1 = tpc_tinyot_triples(ctx, j->n1, j->sec1, &tr1);
    tpc_tinyot_get_stats(ctx, &st1);
    if (j->rc_new_tr1 == 0) {
        j->rc_new_ab = tpc_tinyot_abits(ctx, j->n_abits, &j->ab_new);
    }
    tpc_tinyot_get_stats(ctx, &st2);
    j->ab_refills_delta = st2.cot_ferret_refills - st1.cot_ferret_refills;
    if (j->rc_new_ab == 0) {
        j->rc_new_tr2 =
            tpc_tinyot_triples(ctx, j->n2, j->sec2, &j->tr2_new);
    }
    tpc_test_tinyot_transcript_end(ctx, &j->t_new);
    if (j->rc_new_tr1 == 0 && j->rc_new_ab == 0 && j->rc_new_tr2 == 0) {
        tpc_shake256_init(&hst);
        hash_abits(&hst, &tr1.a);
        hash_abits(&hst, &tr1.b);
        hash_abits(&hst, &tr1.c);
        hash_abits(&hst, &j->ab_new);
        hash_abits(&hst, &j->tr2_new.a);
        hash_abits(&hst, &j->tr2_new.b);
        hash_abits(&hst, &j->tr2_new.c);
        tpc_shake256_finalize(&hst);
        tpc_shake256_squeeze(&hst, j->out_new, 32U);
        tpc_shake256_release(&hst);
    }
    tpc_triples_release(&tr1);

    tpc_test_tinyot_snapshot_free(snap);
    tpc_tinyot_free(ctx);
    return (j->rc_old_tr2 == 0 && j->rc_new_tr2 == 0) ? 0 : -1;
}

static void test_boundary_tree_leftovers(void)
{
    leftovers_job_t j[2];
    int rc[2];
    int p;
    size_t i;
    size_t bad_triples = 0U;

    memset(j, 0, sizeof(j));
    for (p = 0; p < 2; p++) {
        /* 3*mr1 = 240,156 > kCotChunk (65,536) and leaves 1,508 boundary
         * COTs under b11/b12 (5,604 under b13); abits(256) draws strictly
         * from those leftovers and the follow-up triples(16) consumes the
         * rest. */
        j[p].n1 = 5003U;
        j[p].sec1 = 40U;
        j[p].n_abits = 256U;
        j[p].n2 = 16U;
        j[p].sec2 = 40U;
    }

    CHECK(tinyot_run_pair(leftovers_worker, &j[0], &j[1], rc) == 0,
          "boundary leftovers: tinyot_run_pair");
    CHECK(j[0].rc_new == 0 && j[1].rc_new == 0,
          "boundary leftovers: setup failed");
    CHECK(j[0].rc_old_tr1 == 0 && j[1].rc_old_tr1 == 0 &&
              j[0].rc_old_ab == 0 && j[1].rc_old_ab == 0 &&
              j[0].rc_old_tr2 == 0 && j[1].rc_old_tr2 == 0,
          "boundary leftovers: baseline non-streaming sequence failed");
    CHECK(j[0].rc_new_tr1 == 0 && j[1].rc_new_tr1 == 0,
          "boundary leftovers: streamed triples failed");
    CHECK(j[0].rc_new_ab == 0 && j[1].rc_new_ab == 0,
          "boundary leftovers: follow-up abits failed");
    CHECK(j[0].rc_new_tr2 == 0 && j[1].rc_new_tr2 == 0,
          "boundary leftovers: follow-up small triples failed");

    if (j[0].rc_new_ab == 0 && j[1].rc_new_ab == 0) {
        CHECK(
            j[0].ab_refills_delta == 0U && j[1].ab_refills_delta == 0U,
            "boundary leftovers: follow-up abits triggered Ferret refill "
            "(%llu, %llu)",
            (unsigned long long)j[0].ab_refills_delta,
            (unsigned long long)j[1].ab_refills_delta);
        CHECK(mac_errors(&j[0].ab_new, &j[1].ab_new, &j[0].delta,
                         &j[1].delta) == 0U,
              "boundary leftovers: follow-up abits MAC relations failed");
    }

    if (j[0].rc_new_tr2 == 0 && j[1].rc_new_tr2 == 0) {
        CHECK(mac_errors(&j[0].tr2_new.a, &j[1].tr2_new.a, &j[0].delta,
                         &j[1].delta) == 0U,
              "boundary leftovers: follow-up triple a MAC relations "
              "failed");
        CHECK(mac_errors(&j[0].tr2_new.b, &j[1].tr2_new.b, &j[0].delta,
                         &j[1].delta) == 0U,
              "boundary leftovers: follow-up triple b MAC relations "
              "failed");
        CHECK(mac_errors(&j[0].tr2_new.c, &j[1].tr2_new.c, &j[0].delta,
                         &j[1].delta) == 0U,
              "boundary leftovers: follow-up triple c MAC relations "
              "failed");
        for (i = 0U; i < j[0].n2; i++) {
            const unsigned a =
                j[0].tr2_new.a.bit[i] ^ j[1].tr2_new.a.bit[i];
            const unsigned b =
                j[0].tr2_new.b.bit[i] ^ j[1].tr2_new.b.bit[i];
            const unsigned c =
                j[0].tr2_new.c.bit[i] ^ j[1].tr2_new.c.bit[i];
            bad_triples += (c != (a & b));
        }
        CHECK(bad_triples == 0U,
              "boundary leftovers: %zu follow-up triples violate c = a&b",
              bad_triples);
    }

    if (j[0].rc_old_tr2 == 0 && j[1].rc_old_tr2 == 0 &&
        j[0].rc_new_tr2 == 0 && j[1].rc_new_tr2 == 0) {
        for (p = 0; p < 2; p++) {
            CHECK(j[p].t_old.tx_bytes == j[p].t_new.tx_bytes &&
                      j[p].t_old.rx_bytes == j[p].t_new.rx_bytes &&
                      j[p].t_old.events == j[p].t_new.events &&
                      j[p].t_old.io_rounds == j[p].t_new.io_rounds &&
                      j[p].t_old.ferret_rounds_send ==
                          j[p].t_new.ferret_rounds_send &&
                      j[p].t_old.ferret_rounds_recv ==
                          j[p].t_new.ferret_rounds_recv,
                  "boundary leftovers P%d: transcript counters differ", p);
            CHECK(memcmp(j[p].t_old.tx_digest, j[p].t_new.tx_digest,
                         32U) == 0 &&
                      memcmp(j[p].t_old.rx_digest, j[p].t_new.rx_digest,
                             32U) == 0 &&
                      memcmp(j[p].t_old.ordered_digest,
                             j[p].t_new.ordered_digest, 32U) == 0 &&
                      memcmp(j[p].t_old.fs_digest, j[p].t_new.fs_digest,
                             16U) == 0,
                  "boundary leftovers P%d: transcript digest mismatch", p);
            CHECK(memcmp(j[p].out_old, j[p].out_new, 32U) == 0,
                  "boundary leftovers P%d: output digest mismatch", p);
        }
        CHECK(
            memcmp(j[0].t_new.tx_digest, j[1].t_new.rx_digest, 32U) == 0 &&
                memcmp(j[0].t_new.rx_digest, j[1].t_new.tx_digest, 32U) ==
                    0 &&
                memcmp(j[0].t_new.fs_digest, j[1].t_new.fs_digest, 16U) ==
                    0,
            "boundary leftovers: cross-party digest mismatch");
        printf(
            "boundary-tree leftovers (n1=%zu -> abits=%zu -> n2=%zu): "
            "MACs, triples, and transcript exact match (tx=%llu B, "
            "ferret_rounds=%llu/%llu)\n",
            j[0].n1, j[0].n_abits, j[0].n2,
            (unsigned long long)j[0].t_new.tx_bytes,
            (unsigned long long)j[0].t_new.ferret_rounds_send,
            (unsigned long long)j[0].t_new.ferret_rounds_recv);
    }

    for (p = 0; p < 2; p++) {
        tpc_abits_release(&j[p].ab_new);
        tpc_triples_release(&j[p].tr2_new);
    }
}

static void test_lpn_kernels(void)
{
    CHECK(tpc_test_tinyot_lpn_kernels() == 0,
          "LPN slice kernels disagree with emp::Lpn::compute_slice");
    printf(
        "LPN slice kernels vs emp::Lpn::compute_slice: exact match "
        "(full and stride-3 sender/receiver across sizes, offsets, "
        "phases)\n");
}

#ifdef __linux__
static size_t count_resident_pages(void *addr, size_t len, size_t ps)
{
    size_t npages = len / ps;
    unsigned char *vec;
    size_t i;
    size_t res = 0U;
    if (npages == 0U) {
        return 0U;
    }
    vec = (unsigned char *)calloc(npages, 1U);
    if (vec == NULL) {
        return npages;
    }
    if (mincore(addr, npages * ps, vec) != 0) {
        free(vec);
        return npages;
    }
    for (i = 0U; i < npages; i++) {
        res += (size_t)(vec[i] & 1U);
    }
    free(vec);
    return res;
}
#endif

static uint8_t pat_bit(size_t i, uint8_t tag)
{
    return (uint8_t)(((i * 131U + tag * 17U + 5U) & 0x7FU) | 1U);
}

static tpc_gf128_t pat_blk(size_t i, uint64_t tag)
{
    tpc_gf128_t b;
    b.w[0] = ((uint64_t)i * 0x9E3779B97F4A7C15ULL) ^
             (tag * 0xBF58476D1CE4E5B9ULL) ^ 1ULL;
    b.w[1] = ((uint64_t)i * 0x94D049BB133111EBULL) ^
             (tag * 0x517CC1B727220A95ULL) ^ 3ULL;
    return b;
}

static void test_discard_page_reclamation(void)
{
    const size_t n = (size_t)1U
                     << 20; /* bit=1 MiB, mac=16 MiB, key=16 MiB */
    tpc_abits_t x;
    tpc_triples_t tr;
    size_t i;
    size_t pos;
    size_t bad = 0U;
#ifdef __linux__
    long ps_l = sysconf(_SC_PAGESIZE);
    size_t ps = (ps_l > 0) ? (size_t)ps_l : 4096U;
    size_t res_bit_before, res_mac_before, res_key_before;
    size_t res_bit_after, res_mac_after, res_key_after;
#endif

    CHECK(tpc_abits_alloc(&x, n) == 0, "discard test: alloc abits");
    for (i = 0U; i < n; i++) {
        x.bit[i] = pat_bit(i, 1U);
        x.mac[i] = pat_blk(i, 2U);
        x.key[i] = pat_blk(i, 3U);
    }

#ifdef __linux__
    res_bit_before = count_resident_pages(x.bit, n, ps);
    res_mac_before = count_resident_pages(x.mac, n * 16U, ps);
    res_key_before = count_resident_pages(x.key, n * 16U, ps);
    CHECK(
        res_bit_before > 0U && res_mac_before > 0U && res_key_before > 0U,
        "discard test: expected resident pages before discard");
#endif

    /* Phase 1: 4200 increments of 1 item each (crosses 1 full page in bit,
     * 16 full pages in mac/key; never covers a page in a single call). */
    pos = 0U;
    for (i = 0U; i < 4200U; i++) {
        tpc_abits_discard_range(&x, pos, pos + 1U);
        pos += 1U;
    }

#ifdef __linux__
    {
        size_t bit_pages = pos / ps;
        size_t blk_pages = (pos * 16U) / ps;
        CHECK(bit_pages >= 1U && blk_pages >= 16U,
              "discard test: phase 1 page counts");
        CHECK(count_resident_pages(x.bit, bit_pages * ps, ps) == 0U,
              "discard test: bit boundary page not reclaimed after 1-item "
              "steps");
        CHECK(
            count_resident_pages(x.mac, blk_pages * ps, ps) == 0U,
            "discard test: mac boundary pages not reclaimed after 1-item "
            "steps");
        CHECK(
            count_resident_pages(x.key, blk_pages * ps, ps) == 0U,
            "discard test: key boundary pages not reclaimed after 1-item "
            "steps");
    }
#endif

    /* Verify unconsumed bytes right across the boundary page are intact.
     */
    for (i = pos; i < pos + 8192U; i++) {
        tpc_gf128_t em = pat_blk(i, 2U);
        tpc_gf128_t ek = pat_blk(i, 3U);
        bad += (x.bit[i] != pat_bit(i, 1U));
        bad += !gf_eq(&x.mac[i], &em);
        bad += !gf_eq(&x.key[i], &ek);
    }
    CHECK(bad == 0U,
          "discard test: %zu corrupted unconsumed items after phase 1",
          bad);

    /* Phase 2: 2000 small non-page-aligned increments of 137 items each.
     */
    for (i = 0U; i < 2000U; i++) {
        size_t next = pos + 137U;
        tpc_abits_discard_range(&x, pos, next);
        pos = next;
    }

#ifdef __linux__
    {
        size_t bit_pages = pos / ps;
        size_t blk_pages = (pos * 16U) / ps;
        CHECK(count_resident_pages(x.bit, bit_pages * ps, ps) == 0U,
              "discard test: bit consumed pages still resident after "
              "phase 2");
        CHECK(count_resident_pages(x.mac, blk_pages * ps, ps) == 0U,
              "discard test: mac consumed pages still resident after "
              "phase 2");
        CHECK(count_resident_pages(x.key, blk_pages * ps, ps) == 0U,
              "discard test: key consumed pages still resident after "
              "phase 2");
        res_bit_after = count_resident_pages(x.bit, n, ps);
        res_mac_after = count_resident_pages(x.mac, n * 16U, ps);
        res_key_after = count_resident_pages(x.key, n * 16U, ps);
        CHECK(res_bit_after + bit_pages <= res_bit_before,
              "discard test: bit total residency did not drop");
        CHECK(res_mac_after + blk_pages <= res_mac_before,
              "discard test: mac total residency did not drop");
        CHECK(res_key_after + blk_pages <= res_key_before,
              "discard test: key total residency did not drop");
    }
#endif

    /* Verify EVERY remaining unconsumed item [pos, n) is preserved
     * bit-for-bit. */
    bad = 0U;
    for (i = pos; i < n; i++) {
        tpc_gf128_t em = pat_blk(i, 2U);
        tpc_gf128_t ek = pat_blk(i, 3U);
        bad += (x.bit[i] != pat_bit(i, 1U));
        bad += !gf_eq(&x.mac[i], &em);
        bad += !gf_eq(&x.key[i], &ek);
    }
    CHECK(bad == 0U,
          "discard test: %zu corrupted unconsumed items after phase 2",
          bad);
    tpc_abits_release(&x);

    /* Phase 3: cumulative tpc_triples_discard_range(0, pos) with small
     * steps. */
    {
        const size_t tn = (size_t)1U << 18; /* mac/key = 4 MiB each */
        memset(&tr, 0, sizeof(tr));
        CHECK(tpc_abits_alloc(&tr.a, tn) == 0 &&
                  tpc_abits_alloc(&tr.b, tn) == 0 &&
                  tpc_abits_alloc(&tr.c, tn) == 0,
              "discard test: alloc triples");
        tr.n = tn;
        for (i = 0U; i < tn; i++) {
            tr.a.bit[i] = pat_bit(i, 4U);
            tr.a.mac[i] = pat_blk(i, 5U);
            tr.a.key[i] = pat_blk(i, 6U);
            tr.b.bit[i] = pat_bit(i, 7U);
            tr.b.mac[i] = pat_blk(i, 8U);
            tr.b.key[i] = pat_blk(i, 9U);
            tr.c.bit[i] = pat_bit(i, 10U);
            tr.c.mac[i] = pat_blk(i, 11U);
            tr.c.key[i] = pat_blk(i, 12U);
        }
        pos = 0U;
        for (i = 0U; i < 1500U; i++) {
            pos += (i < 300U) ? 1U : 73U;
            tpc_triples_discard_range(&tr, 0U, pos);
        }
#ifdef __linux__
        {
            size_t blk_pages = (pos * 16U) / ps;
            CHECK(blk_pages >= 300U, "discard test: triple phase 3 pages");
            CHECK(
                count_resident_pages(tr.a.mac, blk_pages * ps, ps) == 0U &&
                    count_resident_pages(tr.a.key, blk_pages * ps, ps) ==
                        0U &&
                    count_resident_pages(tr.b.mac, blk_pages * ps, ps) ==
                        0U &&
                    count_resident_pages(tr.b.key, blk_pages * ps, ps) ==
                        0U &&
                    count_resident_pages(tr.c.mac, blk_pages * ps, ps) ==
                        0U &&
                    count_resident_pages(tr.c.key, blk_pages * ps, ps) ==
                        0U,
                "discard test: triple consumed pages still resident");
        }
#endif
        bad = 0U;
        for (i = pos; i < tn; i++) {
            tpc_gf128_t am = pat_blk(i, 5U), ak = pat_blk(i, 6U);
            tpc_gf128_t bm = pat_blk(i, 8U), bk = pat_blk(i, 9U);
            tpc_gf128_t cm = pat_blk(i, 11U), ck = pat_blk(i, 12U);
            bad += (tr.a.bit[i] != pat_bit(i, 4U)) ||
                   !gf_eq(&tr.a.mac[i], &am) || !gf_eq(&tr.a.key[i], &ak);
            bad += (tr.b.bit[i] != pat_bit(i, 7U)) ||
                   !gf_eq(&tr.b.mac[i], &bm) || !gf_eq(&tr.b.key[i], &bk);
            bad += (tr.c.bit[i] != pat_bit(i, 10U)) ||
                   !gf_eq(&tr.c.mac[i], &cm) || !gf_eq(&tr.c.key[i], &ck);
        }
        CHECK(
            bad == 0U,
            "discard test: %zu corrupted unconsumed triples after phase 3",
            bad);
        tpc_triples_release(&tr);
    }

    printf(
        "discard page reclamation: small increments reclaim boundary "
        "pages "
        "and preserve all unconsumed bytes\n");
}

int main(int argc, char **argv)
{
    int full = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--full") == 0) {
            full = 1;
        } else {
            fprintf(stderr, "usage: %s [--full]\n", argv[0]);
            return 2;
        }
    }
    if (full) {
        /* ML-DSA-44 group batch size (B=4, mr=18,092,020, 3mr=54,276,060
         * COTs -> 4 Ferret b12 rounds). */
        test_transcript_equivalence(1130751U, 64U, 4U);
        if (failures != 0) {
            printf("test_tinyot --full: %d failure(s)\n", failures);
            return 1;
        }
        printf("test_tinyot --full: all checks passed\n");
        return 0;
    }

    test_bucket_sizes();
    test_lpn_kernels();
    test_discard_page_reclamation();
    test_honest();
    /* Multi-chunk non-refill + two b12 refill-crossing batch sizes (3mr >
     * 16,625,664 COTs) with distinct bucket sizes (B=3, B=5) and
     * non-8-aligned candidate counts (mr % 8 == 4 and mr % 8 == 7). */
    test_transcript_equivalence(5003U, 40U, 0U);
    test_transcript_equivalence(620001U, 40U, 2U);
    test_transcript_equivalence(223002U, 64U, 2U);
    test_boundary_tree_leftovers();
    test_base_rot(72U);
    test_base_rot(96U);
    test_compare_hides_raw_t(-1);
    test_compare_hides_raw_t(0);
    test_compare_hides_raw_t(1);
    test_cheat(MODE_GEN_FAULT, TPC_TINYOT_FAULT_SHARE, 1, 12345,
               "flipped product share in a candidate triple");
    test_cheat(MODE_GEN_FAULT, TPC_TINYOT_FAULT_SHARE, 0, 777,
               "flipped product share in a candidate triple");
    test_cheat(MODE_GEN_FAULT, TPC_TINYOT_FAULT_MAC, 1, 4242,
               "flipped MAC bit in a candidate triple");
    test_cheat(MODE_OPEN_SHARE, TPC_TINYOT_FAULT_NONE, 1, 17,
               "flipped share of an output triple before opening");
    test_cheat(MODE_OPEN_MAC, TPC_TINYOT_FAULT_NONE, 0, 99,
               "flipped MAC bit of an output triple before opening");
    if (failures != 0) {
        printf("test_tinyot: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_tinyot: all checks passed\n");
    return 0;
}
