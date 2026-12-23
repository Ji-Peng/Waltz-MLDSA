/*
 * Unit tests for the user-space WAN link emulator across loopback and
 * TCP transports: named profiles, TPC_NET_PROFILE, 3-round latency,
 * bandwidth serialisation, asymmetric mobile links, wire vs payload
 * counters, and seeded jitter reproducibility.
 */

#define _POSIX_C_SOURCE 200809L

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

#define NS_PER_MS 1000000ULL
#define BPS_PER_MBPS 1000000ULL

static uint64_t abs_diff_u64(uint64_t a, uint64_t b)
{
    return (a >= b) ? (a - b) : (b - a);
}

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        buf[i] = (uint8_t)((seed + i * 73U) & 0xFFU);
    }
}

static void test_profiles_and_env(void)
{
    tpc_net_profile_t prof;
    tpc_net_t p0;
    tpc_net_t p1;

    CHECK(tpc_net_profile_from_name("none", &prof) == 0,
          "none profile lookup failed");
    CHECK(prof.p0_to_p1.delay_ns == 0ULL &&
              prof.p0_to_p1.bandwidth_bps == 0ULL &&
              prof.p0_to_p1.jitter_ns == 0ULL &&
              prof.p1_to_p0.delay_ns == 0ULL &&
              prof.p1_to_p0.bandwidth_bps == 0ULL &&
              prof.p1_to_p0.jitter_ns == 0ULL,
          "none profile mismatch");

    CHECK(tpc_net_profile_from_name("lan", &prof) == 0,
          "lan profile lookup failed");
    CHECK(prof.p0_to_p1.delay_ns == 0ULL &&
              prof.p0_to_p1.bandwidth_bps == 0ULL &&
              prof.p0_to_p1.jitter_ns == 0ULL,
          "lan p0_to_p1 mismatch");
    CHECK(prof.p1_to_p0.delay_ns == 0ULL &&
              prof.p1_to_p0.bandwidth_bps == 0ULL &&
              prof.p1_to_p0.jitter_ns == 0ULL,
          "lan p1_to_p0 mismatch");

    CHECK(tpc_net_profile_from_name("wan50", &prof) == 0,
          "wan50 profile lookup failed");
    CHECK(prof.p0_to_p1.delay_ns == 25ULL * NS_PER_MS &&
              prof.p0_to_p1.bandwidth_bps == 400ULL * BPS_PER_MBPS,
          "wan50 p0_to_p1 mismatch");
    CHECK(prof.p1_to_p0.delay_ns == 25ULL * NS_PER_MS &&
              prof.p1_to_p0.bandwidth_bps == 400ULL * BPS_PER_MBPS,
          "wan50 p1_to_p0 mismatch");

    CHECK(tpc_net_profile_from_name("mobile", &prof) == 0,
          "mobile profile lookup failed");
    CHECK(prof.p0_to_p1.delay_ns == 50ULL * NS_PER_MS &&
              prof.p0_to_p1.bandwidth_bps == 50ULL * BPS_PER_MBPS,
          "mobile uplink mismatch");
    CHECK(prof.p1_to_p0.delay_ns == 50ULL * NS_PER_MS &&
              prof.p1_to_p0.bandwidth_bps == 200ULL * BPS_PER_MBPS,
          "mobile downlink mismatch");

    CHECK(tpc_net_profile_from_name(NULL, &prof) != 0,
          "NULL profile name must fail");
    CHECK(tpc_net_profile_from_name("invalid_profile", &prof) != 0,
          "unknown profile name must fail");

    CHECK(unsetenv(TPC_NET_PROFILE_ENV) == 0, "unsetenv failed");
    CHECK(tpc_net_profile_from_env(&prof) == 0,
          "unset env must default to lan");
    CHECK(prof.p0_to_p1.delay_ns == 0ULL &&
              prof.p1_to_p0.bandwidth_bps == 0ULL,
          "default env profile must be lan");

    CHECK(setenv(TPC_NET_PROFILE_ENV, "mobile", 1) == 0, "setenv failed");
    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0,
          "loopback_pair with TPC_NET_PROFILE=mobile failed");
    CHECK(p0.rx_link.delay_ns == 50ULL * NS_PER_MS &&
              p0.rx_link.bandwidth_bps == 200ULL * BPS_PER_MBPS,
          "p0 downlink from env mismatch");
    CHECK(p1.rx_link.delay_ns == 50ULL * NS_PER_MS &&
              p1.rx_link.bandwidth_bps == 50ULL * BPS_PER_MBPS,
          "p1 uplink from env mismatch");
    tpc_net_close(&p0);
    tpc_net_close(&p1);

    CHECK(setenv(TPC_NET_PROFILE_ENV, "no_such_profile", 1) == 0,
          "setenv invalid failed");
    CHECK(tpc_net_profile_from_env(&prof) != 0,
          "invalid env profile must fail");
    CHECK(tpc_net_loopback_pair(&p0, &p1) != 0,
          "loopback_pair must fail on invalid env profile");

    CHECK(unsetenv(TPC_NET_PROFILE_ENV) == 0, "cleanup unsetenv failed");
}

typedef struct {
    tpc_net_t *net;
    pthread_barrier_t *barrier;
    size_t msg_bytes;
    unsigned int rounds;
    int rc;
} pingpong_arg_t;

static void *pingpong_worker(void *arg)
{
    pingpong_arg_t *w = (pingpong_arg_t *)arg;
    uint8_t *tx = (uint8_t *)malloc(w->msg_bytes);
    uint8_t *rx = (uint8_t *)malloc(w->msg_bytes);
    unsigned int r;

    if (tx == NULL || rx == NULL) {
        free(tx);
        free(rx);
        w->rc = -1;
        return NULL;
    }
    fill_pattern(tx, w->msg_bytes, 0x3AU);

    (void)pthread_barrier_wait(w->barrier);
    w->rc = 0;
    for (r = 0U; r < w->rounds; r++) {
        if (tpc_net_exchange(w->net, tx, w->msg_bytes, rx, w->msg_bytes) !=
            0) {
            w->rc = -1;
            break;
        }
    }

    free(tx);
    free(rx);
    return NULL;
}

static uint64_t run_symmetric_pingpong(tpc_net_t *p0, tpc_net_t *p1,
                                       size_t msg_bytes,
                                       unsigned int rounds)
{
    uint8_t *tx = (uint8_t *)malloc(msg_bytes);
    uint8_t *rx = (uint8_t *)malloc(msg_bytes);
    pthread_barrier_t barrier;
    pingpong_arg_t w1;
    pthread_t tid;
    uint64_t t0;
    uint64_t elapsed;
    unsigned int r;

    CHECK(tx != NULL && rx != NULL, "malloc failed");
    fill_pattern(tx, msg_bytes, 0xA3U);
    CHECK(pthread_barrier_init(&barrier, NULL, 2U) == 0,
          "pthread_barrier_init failed");

    w1.net = p1;
    w1.barrier = &barrier;
    w1.msg_bytes = msg_bytes;
    w1.rounds = rounds;
    w1.rc = -1;

    CHECK(pthread_create(&tid, NULL, pingpong_worker, &w1) == 0,
          "pthread_create failed");
    (void)pthread_barrier_wait(&barrier);
    t0 = tpc_net_now_ns();
    for (r = 0U; r < rounds; r++) {
        CHECK(tpc_net_exchange(p0, tx, msg_bytes, rx, msg_bytes) == 0,
              "p0 exchange failed");
    }
    CHECK(pthread_join(tid, NULL) == 0, "pthread_join failed");
    elapsed = tpc_net_now_ns() - t0;
    CHECK(w1.rc == 0, "p1 exchange failed");

    (void)pthread_barrier_destroy(&barrier);
    free(tx);
    free(rx);
    return elapsed;
}

static void test_lan_no_delay(void)
{
    const size_t msg_bytes = 8192U;
    const unsigned int rounds = 3U;
    tpc_net_t p0;
    tpc_net_t p1;
    uint64_t elapsed_ns;
    uint8_t ftx[128];
    uint8_t frx[128];
    size_t flen = 0U;
    tpc_net_round_stats_t rstat;

    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0, "loopback_pair failed");
    CHECK(tpc_net_set_profile_name(&p0, "lan") == 0 &&
              tpc_net_set_profile_name(&p1, "lan") == 0,
          "set lan profile failed");

    elapsed_ns = run_symmetric_pingpong(&p0, &p1, msg_bytes, rounds);
    CHECK(elapsed_ns < 2ULL * NS_PER_MS, "lan profile exceeded 2 ms");

    CHECK(p0.round_count == rounds && p1.round_count == rounds,
          "lan round_count mismatch");
    CHECK(p0.total_payload_bytes_sent == (uint64_t)rounds * msg_bytes &&
              p0.total_wire_bytes_sent == (uint64_t)rounds * msg_bytes &&
              p0.total_bytes_sent == (uint64_t)rounds * msg_bytes,
          "lan raw exchange counters mismatch");

    fill_pattern(ftx, sizeof(ftx), 0x55U);
    CHECK(tpc_net_send_frame(&p0, ftx, sizeof(ftx)) == 0,
          "lan send_frame failed");
    CHECK(tpc_net_recv_frame(&p1, frx, sizeof(frx), &flen) == 0,
          "lan recv_frame failed");
    CHECK(flen == sizeof(ftx) && memcmp(ftx, frx, sizeof(ftx)) == 0,
          "lan frame payload mismatch");
    tpc_net_end_round(&p0, &rstat);
    CHECK(rstat.payload_bytes_sent == sizeof(ftx) &&
              rstat.wire_bytes_sent ==
                  sizeof(ftx) + TPC_NET_FRAME_HDR_BYTES &&
              rstat.bytes_sent == sizeof(ftx) + TPC_NET_FRAME_HDR_BYTES,
          "framed wire vs payload send counters mismatch");
    tpc_net_end_round(&p1, &rstat);
    CHECK(rstat.payload_bytes_recv == sizeof(ftx) &&
              rstat.wire_bytes_recv ==
                  sizeof(ftx) + TPC_NET_FRAME_HDR_BYTES &&
              rstat.bytes_recv == sizeof(ftx) + TPC_NET_FRAME_HDR_BYTES,
          "framed wire vs payload recv counters mismatch");

    tpc_net_close(&p0);
    tpc_net_close(&p1);
}

static void test_wan50_ping_pong_3rounds(void)
{
    const size_t msg_bytes = 8192U;
    const unsigned int rounds = 3U;
    const uint64_t ser_ns =
        tpc_net_ser_ns(msg_bytes, 400ULL * BPS_PER_MBPS);
    const uint64_t expected_ns =
        (uint64_t)rounds * (25ULL * NS_PER_MS + ser_ns);
    const uint64_t tol_ns = 3ULL * NS_PER_MS;
    tpc_net_t p0;
    tpc_net_t p1;
    uint64_t elapsed_ns;

    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0, "loopback_pair failed");
    CHECK(tpc_net_set_profile_name(&p0, "wan50") == 0 &&
              tpc_net_set_profile_name(&p1, "wan50") == 0,
          "set wan50 profile failed");

    elapsed_ns = run_symmetric_pingpong(&p0, &p1, msg_bytes, rounds);
    if (abs_diff_u64(elapsed_ns, expected_ns) > tol_ns) {
        fprintf(stderr,
                "wan50 3-round ping-pong elapsed=%.3f ms expected=%.3f ms "
                "(tol=3.0 ms)\n",
                (double)elapsed_ns / 1e6, (double)expected_ns / 1e6);
        exit(1);
    }

    CHECK(p0.round_count == rounds && p1.round_count == rounds,
          "wan50 round_count mismatch");
    CHECK(p0.total_payload_bytes_sent == (uint64_t)rounds * msg_bytes &&
              p0.total_payload_bytes_recv == (uint64_t)rounds * msg_bytes,
          "wan50 payload byte counter mismatch");
    CHECK(p0.total_wire_bytes_sent == (uint64_t)rounds * msg_bytes &&
              p0.total_wire_bytes_recv == (uint64_t)rounds * msg_bytes,
          "wan50 wire byte counter mismatch");

    tpc_net_close(&p0);
    tpc_net_close(&p1);
}

typedef struct {
    tpc_net_t *net;
    pthread_barrier_t *barrier;
    const uint8_t *tx;
    size_t len;
    int rc;
} frame_sender_arg_t;

static void *frame_sender_worker(void *arg)
{
    frame_sender_arg_t *s = (frame_sender_arg_t *)arg;
    (void)pthread_barrier_wait(s->barrier);
    s->rc = tpc_net_send_frame(s->net, s->tx, s->len);
    return NULL;
}

static uint64_t measure_oneway_frame(tpc_net_t *sender,
                                     tpc_net_t *receiver,
                                     size_t payload_bytes)
{
    uint8_t *tx = (uint8_t *)malloc(payload_bytes);
    uint8_t *rx = (uint8_t *)malloc(payload_bytes);
    pthread_barrier_t barrier;
    frame_sender_arg_t sarg;
    pthread_t tid;
    size_t rx_len = 0U;
    uint64_t t0;
    uint64_t elapsed;

    CHECK(tx != NULL && rx != NULL, "malloc failed");
    fill_pattern(tx, payload_bytes, 0x99U);
    CHECK(pthread_barrier_init(&barrier, NULL, 2U) == 0,
          "pthread_barrier_init failed");

    sarg.net = sender;
    sarg.barrier = &barrier;
    sarg.tx = tx;
    sarg.len = payload_bytes;
    sarg.rc = -1;

    CHECK(pthread_create(&tid, NULL, frame_sender_worker, &sarg) == 0,
          "pthread_create failed");
    (void)pthread_barrier_wait(&barrier);
    t0 = tpc_net_now_ns();
    CHECK(tpc_net_recv_frame(receiver, rx, payload_bytes, &rx_len) == 0,
          "recv_frame failed");
    elapsed = tpc_net_now_ns() - t0;
    CHECK(pthread_join(tid, NULL) == 0, "pthread_join failed");
    CHECK(sarg.rc == 0, "send_frame failed");
    CHECK(rx_len == payload_bytes && memcmp(tx, rx, payload_bytes) == 0,
          "one-way frame payload mismatch");

    (void)pthread_barrier_destroy(&barrier);
    free(tx);
    free(rx);
    return elapsed;
}

static void test_wan50_bandwidth_1mb(void)
{
    const size_t payload_bytes = 1024U * 1024U;
    const uint64_t wire_bytes =
        (uint64_t)payload_bytes + TPC_NET_FRAME_HDR_BYTES;
    const uint64_t delay_ns = 25ULL * NS_PER_MS;
    const uint64_t expected_ser_ns =
        tpc_net_ser_ns(wire_bytes, 400ULL * BPS_PER_MBPS);
    const uint64_t tol_ns = expected_ser_ns / 20ULL;
    tpc_net_t p0;
    tpc_net_t p1;
    uint64_t elapsed_ns;
    uint64_t measured_ser_ns;

    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0, "loopback_pair failed");
    CHECK(tpc_net_set_profile_name(&p0, "wan50") == 0 &&
              tpc_net_set_profile_name(&p1, "wan50") == 0,
          "set wan50 profile failed");

    elapsed_ns = measure_oneway_frame(&p0, &p1, payload_bytes);
    CHECK(elapsed_ns > delay_ns, "elapsed must exceed propagation delay");
    measured_ser_ns = elapsed_ns - delay_ns;

    if (abs_diff_u64(measured_ser_ns, expected_ser_ns) > tol_ns) {
        fprintf(
            stderr,
            "wan50 1 MB bw term=%.3f ms expected=%.3f ms (5%% tol=%.3f "
            "ms)\n",
            (double)measured_ser_ns / 1e6, (double)expected_ser_ns / 1e6,
            (double)tol_ns / 1e6);
        exit(1);
    }

    CHECK(p0.total_payload_bytes_sent == (uint64_t)payload_bytes &&
              p0.total_wire_bytes_sent == wire_bytes,
          "1 MB sender payload/wire counters mismatch");
    CHECK(p1.total_payload_bytes_recv == (uint64_t)payload_bytes &&
              p1.total_wire_bytes_recv == wire_bytes,
          "1 MB receiver payload/wire counters mismatch");

    tpc_net_close(&p0);
    tpc_net_close(&p1);
}

static void test_mobile_asymmetric(void)
{
    const size_t payload_bytes = 256U * 1024U;
    const uint64_t wire_bytes =
        (uint64_t)payload_bytes + TPC_NET_FRAME_HDR_BYTES;
    const uint64_t delay_ns = 50ULL * NS_PER_MS;
    const uint64_t exp_up_ns =
        delay_ns + tpc_net_ser_ns(wire_bytes, 50ULL * BPS_PER_MBPS);
    const uint64_t exp_down_ns =
        delay_ns + tpc_net_ser_ns(wire_bytes, 200ULL * BPS_PER_MBPS);
    const uint64_t tol_ns = 5ULL * NS_PER_MS;
    tpc_net_t p0;
    tpc_net_t p1;
    uint64_t up_ns;
    uint64_t down_ns;

    CHECK(tpc_net_loopback_pair(&p0, &p1) == 0, "loopback_pair failed");
    CHECK(tpc_net_set_profile_name(&p0, "mobile") == 0 &&
              tpc_net_set_profile_name(&p1, "mobile") == 0,
          "set mobile profile failed");

    up_ns = measure_oneway_frame(&p0, &p1, payload_bytes);
    down_ns = measure_oneway_frame(&p1, &p0, payload_bytes);

    CHECK(up_ns > down_ns + 20ULL * NS_PER_MS,
          "mobile uplink must be significantly slower than downlink");
    if (abs_diff_u64(up_ns, exp_up_ns) > tol_ns ||
        abs_diff_u64(down_ns, exp_down_ns) > tol_ns) {
        fprintf(stderr,
                "mobile asymmetric: up=%.3f ms (exp=%.3f), down=%.3f ms "
                "(exp=%.3f)\n",
                (double)up_ns / 1e6, (double)exp_up_ns / 1e6,
                (double)down_ns / 1e6, (double)exp_down_ns / 1e6);
        exit(1);
    }

    tpc_net_close(&p0);
    tpc_net_close(&p1);
}

typedef struct {
    uint16_t port;
    pthread_barrier_t *barrier;
    size_t msg_bytes;
    int rc;
} tcp_wan_client_t;

static void *tcp_wan_client_fn(void *arg)
{
    tcp_wan_client_t *c = (tcp_wan_client_t *)arg;
    tpc_net_t cli;
    uint8_t *tx = (uint8_t *)malloc(c->msg_bytes);
    uint8_t *rx = (uint8_t *)malloc(c->msg_bytes);

    if (tx == NULL || rx == NULL) {
        free(tx);
        free(rx);
        c->rc = -1;
        return NULL;
    }
    fill_pattern(tx, c->msg_bytes, 0xC1U);

    if (tpc_net_tcp_connect(&cli, "127.0.0.1", c->port, 1U, 5000U) != 0) {
        free(tx);
        free(rx);
        c->rc = -1;
        return NULL;
    }
    if (tpc_net_set_profile_name(&cli, "wan50") != 0) {
        tpc_net_close(&cli);
        free(tx);
        free(rx);
        c->rc = -1;
        return NULL;
    }

    (void)pthread_barrier_wait(c->barrier);
    c->rc = tpc_net_exchange(&cli, tx, c->msg_bytes, rx, c->msg_bytes);
    tpc_net_close(&cli);
    free(tx);
    free(rx);
    return NULL;
}

static void test_tcp_wan50(void)
{
    const size_t msg_bytes = 8192U;
    const uint64_t expected_ns =
        25ULL * NS_PER_MS +
        tpc_net_ser_ns(msg_bytes, 400ULL * BPS_PER_MBPS);
    const uint64_t tol_ns = 3ULL * NS_PER_MS;
    int listen_fd = -1;
    uint16_t port = 0U;
    tpc_net_t srv;
    tpc_net_t listen_wrap;
    pthread_barrier_t barrier;
    tcp_wan_client_t cli;
    pthread_t tid;
    uint8_t *tx = (uint8_t *)malloc(msg_bytes);
    uint8_t *rx = (uint8_t *)malloc(msg_bytes);
    uint64_t t0;
    uint64_t elapsed_ns;

    CHECK(tx != NULL && rx != NULL, "malloc failed");
    fill_pattern(tx, msg_bytes, 0x1CU);
    CHECK(tpc_net_tcp_listen("127.0.0.1", 0U, &listen_fd, &port) == 0,
          "tcp_listen failed");
    CHECK(pthread_barrier_init(&barrier, NULL, 2U) == 0,
          "pthread_barrier_init failed");

    cli.port = port;
    cli.barrier = &barrier;
    cli.msg_bytes = msg_bytes;
    cli.rc = -1;

    CHECK(pthread_create(&tid, NULL, tcp_wan_client_fn, &cli) == 0,
          "pthread_create failed");
    CHECK(tpc_net_tcp_accept(&srv, listen_fd, 0U) == 0,
          "tcp_accept failed");
    CHECK(tpc_net_set_profile_name(&srv, "wan50") == 0,
          "tcp set wan50 failed");

    (void)pthread_barrier_wait(&barrier);
    t0 = tpc_net_now_ns();
    CHECK(tpc_net_exchange(&srv, tx, msg_bytes, rx, msg_bytes) == 0,
          "tcp wan50 exchange failed");
    CHECK(pthread_join(tid, NULL) == 0, "pthread_join failed");
    elapsed_ns = tpc_net_now_ns() - t0;
    CHECK(cli.rc == 0, "tcp client exchange failed");

    if (abs_diff_u64(elapsed_ns, expected_ns) > tol_ns) {
        fprintf(stderr,
                "tcp wan50 elapsed=%.3f ms expected=%.3f ms (tol=3.0 "
                "ms)\n",
                (double)elapsed_ns / 1e6, (double)expected_ns / 1e6);
        exit(1);
    }

    tpc_net_close(&srv);
    memset(&listen_wrap, 0, sizeof(listen_wrap));
    listen_wrap.rx_fd = listen_fd;
    listen_wrap.tx_fd = listen_fd;
    tpc_net_close(&listen_wrap);
    (void)pthread_barrier_destroy(&barrier);
    free(tx);
    free(rx);
}

static void test_jitter_reproducible(void)
{
    const uint64_t seed = 0x123456789ABCDEF0ULL;
    const tpc_net_link_t link = {25ULL * NS_PER_MS, 400ULL * BPS_PER_MBPS,
                                 5ULL * NS_PER_MS, seed};
    tpc_net_link_state_t st_a;
    tpc_net_link_state_t st_b;
    tpc_net_link_state_t st_diff_seed;
    tpc_net_link_state_t st_rev_dir;
    uint64_t prev_a = 0ULL;
    int saw_variation = 0;
    int diff_from_seed = 0;
    int diff_from_dir = 0;
    unsigned int i;

    tpc_net_link_state_init(&st_a, seed, 0U, 1U);
    tpc_net_link_state_init(&st_b, seed, 0U, 1U);
    tpc_net_link_state_init(&st_diff_seed, seed + 1ULL, 0U, 1U);
    tpc_net_link_state_init(&st_rev_dir, seed, 1U, 0U);

    for (i = 0U; i < 128U; i++) {
        uint64_t t_send = (uint64_t)i * 100000000ULL;
        uint64_t wire = 1024U + (uint64_t)i * 16U;
        uint64_t ra = tpc_net_link_deliver_ns(&link, &st_a, t_send, wire);
        uint64_t rb = tpc_net_link_deliver_ns(&link, &st_b, t_send, wire);
        uint64_t rc =
            tpc_net_link_deliver_ns(&link, &st_diff_seed, t_send, wire);
        uint64_t rd =
            tpc_net_link_deliver_ns(&link, &st_rev_dir, t_send, wire);
        uint64_t no_jitter_ready =
            t_send + tpc_net_ser_ns(wire, link.bandwidth_bps) +
            link.delay_ns;

        CHECK(ra == rb, "same seed must yield identical ready timestamps");
        CHECK(ra >= prev_a, "FIFO order violated on directed link");
        prev_a = ra;

        if (ra != no_jitter_ready) {
            saw_variation = 1;
        }
        if (ra != rc) {
            diff_from_seed = 1;
        }
        if (ra != rd) {
            diff_from_dir = 1;
        }
    }

    CHECK(saw_variation, "jitter produced no delay variation");
    CHECK(diff_from_seed, "different seeds must produce different jitter");
    CHECK(diff_from_dir,
          "opposite directions must use independent jitter streams");

    /* Verify live receive-side delivery with jitter enabled. */
    {
        tpc_net_t p0;
        tpc_net_t p1;
        tpc_net_link_t live_link = {10ULL * NS_PER_MS, 0ULL,
                                    2ULL * NS_PER_MS, 42ULL};
        uint64_t elapsed;

        CHECK(tpc_net_loopback_pair(&p0, &p1) == 0,
              "loopback_pair failed");
        CHECK(tpc_net_set_rx_link(&p1, &live_link) == 0,
              "set_rx_link failed");
        elapsed = measure_oneway_frame(&p0, &p1, 256U);
        CHECK(elapsed > 0ULL, "live jitter delivery failed");
        tpc_net_close(&p0);
        tpc_net_close(&p1);
    }
}

int main(void)
{
    test_profiles_and_env();
    test_lan_no_delay();
    test_wan50_ping_pong_3rounds();
    test_wan50_bandwidth_1mb();
    test_mobile_asymmetric();
    test_tcp_wan50();
    test_jitter_reproducible();
    printf("test_wan: PASS (lan, wan50, mobile, TCP, jitter)\n");
    return 0;
}
