/*
 * Unit tests for the two-party transport layer (loopback pipe pair and
 * blocking TCP), per-round byte counters, and round counter.
 */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "net.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            exit(1);                                                  \
        }                                                             \
    } while (0)

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        buf[i] = (uint8_t)((seed + i * 131U) & 0xFFU);
    }
}

static void test_loopback_sequential(void)
{
    tpc_net_t p0;
    tpc_net_t p1;
    uint8_t msg0[64];
    uint8_t msg1[96];
    uint8_t rx0[96];
    uint8_t rx1[64];
    uint8_t frame_tx[48];
    uint8_t frame_rx[64];
    size_t frame_len = 0U;
    tpc_net_round_stats_t rstat;

    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0, "loopback_pair failed");
    CHECK(p0.party_id == 0U && p1.party_id == 1U, "party_id mismatch");

    fill_pattern(msg0, sizeof(msg0), 0x11U);
    fill_pattern(msg1, sizeof(msg1), 0x22U);
    fill_pattern(frame_tx, sizeof(frame_tx), 0x33U);

    /* Round 0: P0 -> P1 (64 B), P1 -> P0 (96 B). */
    CHECK(tpc_net_send(&p0, msg0, sizeof(msg0)) == 0, "p0 send failed");
    CHECK(tpc_net_recv(&p1, rx1, sizeof(rx1)) == 0, "p1 recv failed");
    CHECK(memcmp(msg0, rx1, sizeof(msg0)) == 0, "msg0 payload mismatch");

    CHECK(tpc_net_send(&p1, msg1, sizeof(msg1)) == 0, "p1 send failed");
    CHECK(tpc_net_recv(&p0, rx0, sizeof(rx0)) == 0, "p0 recv failed");
    CHECK(memcmp(msg1, rx0, sizeof(msg1)) == 0, "msg1 payload mismatch");

    tpc_net_end_round(&p0, &rstat);
    CHECK(rstat.bytes_sent == 64ULL && rstat.bytes_recv == 96ULL,
          "p0 round 0 stats mismatch");
    tpc_net_end_round(&p1, &rstat);
    CHECK(rstat.bytes_sent == 96ULL && rstat.bytes_recv == 64ULL,
          "p1 round 0 stats mismatch");

    /* Round 1: length-prefixed frame P0 -> P1 (4-byte header + 48 B). */
    CHECK(tpc_net_send_frame(&p0, frame_tx, sizeof(frame_tx)) == 0,
          "p0 send_frame failed");
    CHECK(tpc_net_recv_frame(&p1, frame_rx, sizeof(frame_rx),
                             &frame_len) == 0,
          "p1 recv_frame failed");
    CHECK(frame_len == sizeof(frame_tx), "frame length mismatch");
    CHECK(memcmp(frame_tx, frame_rx, sizeof(frame_tx)) == 0,
          "frame payload mismatch");

    tpc_net_end_round(&p0, NULL);
    tpc_net_end_round(&p1, NULL);

    CHECK(p0.round_count == 2ULL && p1.round_count == 2ULL,
          "round_count mismatch");
    CHECK(p0.rounds_recorded == 2U && p1.rounds_recorded == 2U,
          "rounds_recorded mismatch");
    CHECK(p0.rounds[0].bytes_sent == 64ULL &&
              p0.rounds[0].bytes_recv == 96ULL,
          "p0 stored round 0 mismatch");
    CHECK(p0.rounds[1].bytes_sent == 52ULL &&
              p0.rounds[1].bytes_recv == 0ULL,
          "p0 stored round 1 mismatch");
    CHECK(p0.total_bytes_sent == 116ULL && p0.total_bytes_recv == 96ULL,
          "p0 totals mismatch");
    CHECK(p1.total_bytes_sent == 96ULL && p1.total_bytes_recv == 116ULL,
          "p1 totals mismatch");

    tpc_net_reset_stats(&p0);
    CHECK(p0.round_count == 0ULL && p0.total_bytes_sent == 0ULL &&
              p0.total_bytes_recv == 0ULL && p0.rounds_recorded == 0U,
          "reset_stats did not zero counters");

    tpc_net_close(&p0);
    tpc_net_close(&p1);
    tpc_net_close(&p0);
}

typedef struct {
    tpc_net_t *net;
    const uint8_t *tx0;
    size_t tx0_len;
    uint8_t *rx0;
    size_t rx0_len;
    const uint8_t *tx1;
    size_t tx1_len;
    uint8_t *rx1;
    size_t rx1_len;
    int rc;
} exchange_worker_t;

static void *exchange_thread_fn(void *arg)
{
    exchange_worker_t *w = (exchange_worker_t *)arg;
    w->rc =
        tpc_net_exchange(w->net, w->tx0, w->tx0_len, w->rx0, w->rx0_len);
    if (w->rc == 0) {
        w->rc = tpc_net_exchange(w->net, w->tx1, w->tx1_len, w->rx1,
                                 w->rx1_len);
    }
    return NULL;
}

static void test_loopback_large_exchange(void)
{
    const size_t len_a0 = 262144U;
    const size_t len_b0 = 196608U;
    const size_t len_a1 = 4096U;
    const size_t len_b1 = 131072U;
    uint8_t *a_tx0 = (uint8_t *)malloc(len_a0);
    uint8_t *b_tx0 = (uint8_t *)malloc(len_b0);
    uint8_t *a_rx0 = (uint8_t *)malloc(len_b0);
    uint8_t *b_rx0 = (uint8_t *)malloc(len_a0);
    uint8_t *a_tx1 = (uint8_t *)malloc(len_a1);
    uint8_t *b_tx1 = (uint8_t *)malloc(len_b1);
    uint8_t *a_rx1 = (uint8_t *)malloc(len_b1);
    uint8_t *b_rx1 = (uint8_t *)malloc(len_a1);
    tpc_net_t p0;
    tpc_net_t p1;
    exchange_worker_t w1;
    pthread_t tid;

    CHECK(a_tx0 && b_tx0 && a_rx0 && b_rx0 && a_tx1 && b_tx1 && a_rx1 &&
              b_rx1,
          "malloc failed");
    fill_pattern(a_tx0, len_a0, 0x41U);
    fill_pattern(b_tx0, len_b0, 0x52U);
    fill_pattern(a_tx1, len_a1, 0x63U);
    fill_pattern(b_tx1, len_b1, 0x74U);

    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0, "loopback_pair failed");

    w1.net = &p1;
    w1.tx0 = b_tx0;
    w1.tx0_len = len_b0;
    w1.rx0 = b_rx0;
    w1.rx0_len = len_a0;
    w1.tx1 = b_tx1;
    w1.tx1_len = len_b1;
    w1.rx1 = b_rx1;
    w1.rx1_len = len_a1;
    w1.rc = -1;

    CHECK(pthread_create(&tid, NULL, exchange_thread_fn, &w1) == 0,
          "pthread_create failed");
    CHECK(tpc_net_exchange(&p0, a_tx0, len_a0, a_rx0, len_b0) == 0,
          "p0 round 0 exchange failed");
    CHECK(tpc_net_exchange(&p0, a_tx1, len_a1, a_rx1, len_b1) == 0,
          "p0 round 1 exchange failed");
    CHECK(pthread_join(tid, NULL) == 0, "pthread_join failed");
    CHECK(w1.rc == 0, "p1 exchange failed");

    CHECK(memcmp(a_rx0, b_tx0, len_b0) == 0, "p0 rx0 mismatch");
    CHECK(memcmp(b_rx0, a_tx0, len_a0) == 0, "p1 rx0 mismatch");
    CHECK(memcmp(a_rx1, b_tx1, len_b1) == 0, "p0 rx1 mismatch");
    CHECK(memcmp(b_rx1, a_tx1, len_a1) == 0, "p1 rx1 mismatch");

    CHECK(p0.round_count == 2ULL && p1.round_count == 2ULL,
          "exchange round_count mismatch");
    CHECK(p0.rounds[0].bytes_sent == (uint64_t)len_a0 &&
              p0.rounds[0].bytes_recv == (uint64_t)len_b0,
          "p0 exchange round 0 stats mismatch");
    CHECK(p0.rounds[1].bytes_sent == (uint64_t)len_a1 &&
              p0.rounds[1].bytes_recv == (uint64_t)len_b1,
          "p0 exchange round 1 stats mismatch");
    CHECK(p0.total_bytes_sent == (uint64_t)(len_a0 + len_a1) &&
              p0.total_bytes_recv == (uint64_t)(len_b0 + len_b1),
          "p0 exchange totals mismatch");
    CHECK(p1.total_bytes_sent == p0.total_bytes_recv &&
              p1.total_bytes_recv == p0.total_bytes_sent,
          "p1 exchange totals symmetry mismatch");

    tpc_net_close(&p0);
    tpc_net_close(&p1);
    free(a_tx0);
    free(b_tx0);
    free(a_rx0);
    free(b_rx0);
    free(a_tx1);
    free(b_tx1);
    free(a_rx1);
    free(b_rx1);
}

typedef struct {
    uint16_t port;
    tpc_net_t net;
    int rc;
} tcp_client_arg_t;

static void *tcp_client_fn(void *arg)
{
    tcp_client_arg_t *c = (tcp_client_arg_t *)arg;
    uint8_t tx[1024];
    uint8_t rx[512];

    fill_pattern(tx, sizeof(tx), 0xA5U);
    c->rc = tpc_net_tcp_connect(&c->net, "127.0.0.1", c->port, 1U, 5000U);
    if (c->rc != 0) {
        return NULL;
    }
    c->rc = tpc_net_exchange(&c->net, tx, sizeof(tx), rx, sizeof(rx));
    return NULL;
}

static void test_tcp_loopback(void)
{
    int listen_fd = -1;
    uint16_t port = 0U;
    tpc_net_t srv;
    tcp_client_arg_t cli;
    pthread_t tid;
    uint8_t srv_tx[512];
    uint8_t srv_rx[1024];
    uint8_t exp_cli_tx[1024];

    fill_pattern(srv_tx, sizeof(srv_tx), 0x5AU);
    fill_pattern(exp_cli_tx, sizeof(exp_cli_tx), 0xA5U);

    CHECK(tpc_net_tcp_listen("127.0.0.1", 0U, &listen_fd, &port) == 0,
          "tcp_listen failed");
    CHECK(port > 0U, "ephemeral port must be non-zero");

    memset(&cli, 0, sizeof(cli));
    cli.port = port;
    cli.rc = -1;

    CHECK(pthread_create(&tid, NULL, tcp_client_fn, &cli) == 0,
          "pthread_create failed");
    CHECK(tpc_net_tcp_accept(&srv, listen_fd, 0U) == 0,
          "tcp_accept failed");
    CHECK(tpc_net_exchange(&srv, srv_tx, sizeof(srv_tx), srv_rx,
                           sizeof(srv_rx)) == 0,
          "tcp server exchange failed");
    CHECK(pthread_join(tid, NULL) == 0, "pthread_join failed");
    CHECK(cli.rc == 0, "tcp client failed");

    CHECK(memcmp(srv_rx, exp_cli_tx, sizeof(srv_rx)) == 0,
          "tcp payload mismatch");
    CHECK(srv.round_count == 1ULL && cli.net.round_count == 1ULL,
          "tcp round_count mismatch");
    CHECK(srv.rounds[0].bytes_sent == 512ULL &&
              srv.rounds[0].bytes_recv == 1024ULL,
          "tcp server round stats mismatch");
    CHECK(cli.net.rounds[0].bytes_sent == 1024ULL &&
              cli.net.rounds[0].bytes_recv == 512ULL,
          "tcp client round stats mismatch");

    tpc_net_close(&srv);
    tpc_net_close(&cli.net);
    {
        tpc_net_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        tmp.rx_fd = listen_fd;
        tmp.tx_fd = listen_fd;
        tpc_net_close(&tmp);
    }
}

static void test_recv_timeout(void)
{
    tpc_net_t p0;
    tpc_net_t p1;
    uint8_t tx[16];
    uint8_t rx[16];
    size_t flen = 0U;
    uint64_t t0;
    uint64_t dt_ms;

    CHECK(tpc_net_set_recv_timeout(NULL, 100U) == -1,
          "set_recv_timeout(NULL) must fail");

    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0, "loopback_pair failed");
    CHECK(p0.recv_timeout_ms == TPC_NET_DEFAULT_RECV_TIMEOUT_MS,
          "default recv timeout mismatch");
    CHECK(tpc_net_set_recv_timeout(&p0, 80U) == 0,
          "set_recv_timeout failed");
    CHECK(p0.recv_timeout_ms == 80U, "recv_timeout_ms not updated");
    CHECK(tpc_net_set_recv_timeout(&p0, 0U) == 0,
          "set_recv_timeout(0) failed");
    CHECK(p0.recv_timeout_ms == TPC_NET_DEFAULT_RECV_TIMEOUT_MS,
          "set_recv_timeout(0) did not restore default");

    CHECK(tpc_net_set_recv_timeout(&p0, 80U) == 0,
          "set_recv_timeout(80) failed");
    memset(tx, 0x5AU, sizeof(tx));

    t0 = tpc_net_now_ns();
    CHECK(tpc_net_recv(&p0, rx, sizeof(rx)) == -1,
          "silent tpc_net_recv did not time out");
    dt_ms = (tpc_net_now_ns() - t0) / 1000000ULL;
    CHECK(dt_ms >= 50ULL && dt_ms < 2000ULL,
          "tpc_net_recv timeout duration out of range");

    t0 = tpc_net_now_ns();
    CHECK(tpc_net_recv_frame(&p0, rx, sizeof(rx), &flen) == -1,
          "silent tpc_net_recv_frame did not time out");
    dt_ms = (tpc_net_now_ns() - t0) / 1000000ULL;
    CHECK(dt_ms >= 50ULL && dt_ms < 2000ULL,
          "tpc_net_recv_frame timeout duration out of range");

    t0 = tpc_net_now_ns();
    CHECK(tpc_net_exchange(&p0, tx, sizeof(tx), rx, sizeof(rx)) == -1,
          "silent tpc_net_exchange did not time out");
    dt_ms = (tpc_net_now_ns() - t0) / 1000000ULL;
    CHECK(dt_ms >= 50ULL && dt_ms < 2000ULL,
          "tpc_net_exchange timeout duration out of range");

    tpc_net_close(&p0);
    tpc_net_close(&p1);
}

int main(void)
{
    test_loopback_sequential();
    test_loopback_large_exchange();
    test_tcp_loopback();
    test_recv_timeout();
    printf(
        "test_net: PASS (loopback pipe pair + blocking TCP + recv "
        "timeout)\n");
    return 0;
}
