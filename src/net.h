/*
 * Two-party blocking TCP transport and in-process loopback pipe pair,
 * with per-round byte counters, a round counter, and an optional
 * user-space receive-side WAN link emulator.
 */

#ifndef TPC_NET_H
#define TPC_NET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TPC_NET_MAX_ROUNDS 64U
#define TPC_NET_DEFAULT_CONNECT_TIMEOUT_MS 10000U
#define TPC_NET_DEFAULT_RECV_TIMEOUT_MS 30000U
#define TPC_NET_MAX_FRAME_BYTES (64U * 1024U * 1024U)
#define TPC_NET_FRAME_HDR_BYTES 4U
#define TPC_NET_PROFILE_ENV "TPC_NET_PROFILE"

/*
 * Emulated directed link parameters.
 *
 * A frame of B wire bytes (header plus payload) handed to the link at
 * time t_send is delivered no earlier than
 *   start      = max(t_send, busy_until)
 *   busy_until = start + ceil(B * 8 * 10^9 / bandwidth_bps)
 *   ready      = max(busy_until + max(0, delay_ns + J), last_ready)
 * where J ~ N(0, jitter_ns^2) is drawn from a seeded PRNG and the final
 * max preserves per-link FIFO order. A zero bandwidth disables
 * serialisation delay; a zero jitter sets J = 0.
 */
typedef struct {
    uint64_t delay_ns;
    uint64_t bandwidth_bps;
    uint64_t jitter_ns;
    uint64_t seed;
} tpc_net_link_t;

/* Per-direction link parameters for a two-party connection. */
typedef struct {
    tpc_net_link_t p0_to_p1;
    tpc_net_link_t p1_to_p0;
} tpc_net_profile_t;

/* Per-direction runtime state for an emulated directed link. */
typedef struct {
    uint64_t busy_until_ns;
    uint64_t last_ready_ns;
    uint64_t rng_state;
} tpc_net_link_state_t;

typedef struct {
    uint64_t bytes_sent;
    uint64_t bytes_recv;
    uint64_t payload_bytes_sent;
    uint64_t payload_bytes_recv;
    uint64_t wire_bytes_sent;
    uint64_t wire_bytes_recv;
} tpc_net_round_stats_t;

typedef struct tpc_net_mux tpc_net_mux_t;

typedef struct tpc_net {
    int rx_fd;
    int tx_fd;
    int separate_fds;
    uint8_t party_id;
    uint32_t recv_timeout_ms;
    tpc_net_link_t rx_link;
    tpc_net_link_state_t rx_link_state;
    uint64_t total_bytes_sent;
    uint64_t total_bytes_recv;
    uint64_t total_payload_bytes_sent;
    uint64_t total_payload_bytes_recv;
    uint64_t total_wire_bytes_sent;
    uint64_t total_wire_bytes_recv;
    uint8_t tx_since_rx;
    uint64_t sync_rtts;
    uint64_t exchanges;
    uint64_t recv_after_send;
    uint64_t recv_calls;
    uint64_t send_calls;
    uint64_t round_count;
    uint64_t cur_round_sent;
    uint64_t cur_round_recv;
    uint64_t cur_round_payload_sent;
    uint64_t cur_round_payload_recv;
    uint64_t cur_round_wire_sent;
    uint64_t cur_round_wire_recv;
    size_t rounds_recorded;
    tpc_net_round_stats_t rounds[TPC_NET_MAX_ROUNDS];
    tpc_net_mux_t *mux;
#ifdef TPC_TESTING
    void (*test_rush_fn)(void *ctx, uint64_t round, size_t n_lanes,
                         void **tx, const size_t *tx_len, void **rx,
                         const size_t *rx_len);
    void *test_rush_ctx;
#endif
} tpc_net_t;

/* Monotonic timestamp in nanoseconds. */
uint64_t tpc_net_now_ns(void);

/*
 * Populate `out` with a named network profile:
 *   - "none":   no emulation (real network only; zero delay, unlimited
 *               bandwidth, zero jitter)
 *   - "lan":    no emulation (zero delay, unlimited bandwidth, zero
 * jitter)
 *   - "wan50":  25 ms one-way delay, 400 Mbps each way
 *   - "mobile": 50 ms one-way delay, 50 Mbps uplink (P0 -> P1),
 *               200 Mbps downlink (P1 -> P0)
 * Returns 0 on success, -1 on NULL or unknown profile name.
 */
int tpc_net_profile_from_name(const char *name, tpc_net_profile_t *out);

/*
 * Populate `out` from the TPC_NET_PROFILE environment variable.
 * When unset or empty, selects "lan". Returns 0 on success, -1 if set to
 * an unknown profile name.
 */
int tpc_net_profile_from_env(tpc_net_profile_t *out);

/*
 * Serialisation time of `wire_bytes` at `bps` in nanoseconds, rounded up
 * (0 if `bps` or `wire_bytes` is 0).
 */
uint64_t tpc_net_ser_ns(uint64_t wire_bytes, uint64_t bps);

/* Initialise the state of the directed link `src_id -> dst_id`. */
void tpc_net_link_state_init(tpc_net_link_state_t *st, uint64_t seed,
                             uint8_t src_id, uint8_t dst_id);

/*
 * Apply `link` to a frame of `wire_bytes` departing at `t_send_ns`,
 * advance `st`, and return its ready time in nanoseconds.
 */
uint64_t tpc_net_link_deliver_ns(const tpc_net_link_t *link,
                                 tpc_net_link_state_t *st,
                                 uint64_t t_send_ns, uint64_t wire_bytes);

/*
 * Configure the incoming (receive-side) emulated link on `net` and reset
 * its link state. Passing NULL clears emulation ("lan").
 * Returns 0 on success, -1 on invalid arguments.
 */
int tpc_net_set_rx_link(tpc_net_t *net, const tpc_net_link_t *link);

/*
 * Apply a two-direction profile to `net` using `net->party_id`
 * (P0 receives on p1_to_p0; P1 receives on p0_to_p1).
 * Returns 0 on success, -1 on invalid arguments or party_id > 1.
 */
int tpc_net_set_profile(tpc_net_t *net, const tpc_net_profile_t *profile);

/* Select a named profile on `net` ("none", "lan", "wan50", "mobile"). */
int tpc_net_set_profile_name(tpc_net_t *net, const char *name);

/* Apply the TPC_NET_PROFILE environment variable to `net`. */
int tpc_net_set_profile_env(tpc_net_t *net);

/*
 * Set the per-receive timeout on `net` in milliseconds. Passing 0 restores
 * the default (TPC_NET_DEFAULT_RECV_TIMEOUT_MS). Every protocol receive
 * aborts and returns -1 if the peer fails to deliver the expected bytes
 * within this timeout. Returns 0 on success, -1 if `net` is NULL.
 */
int tpc_net_set_recv_timeout(tpc_net_t *net, uint32_t timeout_ms);

/*
 * Bind and listen on `bind_host:port` (pass NULL for INADDR_ANY/:: and 0
 * for an ephemeral port). Writes the listening fd to `*listen_fd_out` and,
 * if `bound_port_out` is non-NULL, the bound port number.
 * Returns 0 on success, -1 on error.
 */
int tpc_net_tcp_listen(const char *bind_host, uint16_t port,
                       int *listen_fd_out, uint16_t *bound_port_out);

/*
 * Accept one peer connection on `listen_fd` and initialize `net` with
 * `party_id` (0 or 1). Does not close `listen_fd`.
 * Returns 0 on success, -1 on error.
 */
int tpc_net_tcp_accept(tpc_net_t *net, int listen_fd, uint8_t party_id);

/*
 * Listen on `bind_host:port`, accept a single connection into `net`, and
 * close the listening socket. Returns 0 on success, -1 on error.
 */
int tpc_net_tcp_server(tpc_net_t *net, const char *bind_host,
                       uint16_t port, uint8_t party_id);

/*
 * Connect over blocking TCP to `host:port`, retrying on ECONNREFUSED until
 * `timeout_ms` elapses (0 uses TPC_NET_DEFAULT_CONNECT_TIMEOUT_MS).
 * Returns 0 on success, -1 on error.
 */
int tpc_net_tcp_connect(tpc_net_t *net, const char *host, uint16_t port,
                        uint8_t party_id, uint32_t timeout_ms);

/*
 * Create a connected in-process bidirectional pipe pair for tests.
 * Sets p0->party_id = 0 and p1->party_id = 1.
 * Returns 0 on success, -1 on error.
 */
int tpc_net_loopback_pair(tpc_net_t *p0, tpc_net_t *p1);

/*
 * Blocking exact-length send/recv. Updates total and current-round byte
 * counters. Returns 0 on success, -1 on EOF or I/O error.
 */
int tpc_net_send(tpc_net_t *net, const void *buf, size_t len);
int tpc_net_recv(tpc_net_t *net, void *buf, size_t len);

/*
 * Length-prefixed framing helpers (4-byte little-endian length prefix).
 * Returns 0 on success, -1 on error or if frame exceeds `cap`.
 */
int tpc_net_send_frame(tpc_net_t *net, const void *buf, size_t len);
int tpc_net_recv_frame(tpc_net_t *net, void *buf, size_t cap,
                       size_t *len_out);

/*
 * Commit the current round's byte counts to
 * `net->rounds[net->round_count]` (up to TPC_NET_MAX_ROUNDS), increment
 * `net->round_count`, reset current round counters, and optionally copy
 * the round's counts into `*stats_out`.
 */
void tpc_net_end_round(tpc_net_t *net, tpc_net_round_stats_t *stats_out);

/*
 * Simultaneous bidirectional round exchange: concurrently sends
 * `send_buf[0..send_len)` and receives `recv_buf[0..recv_len)` without
 * deadlocking on full socket/pipe buffers, then commits the round via
 * tpc_net_end_round(). Returns 0 on success, -1 on error.
 */
int tpc_net_exchange(tpc_net_t *net, const void *send_buf, size_t send_len,
                     void *recv_buf, size_t recv_len);

/* Reset all byte and round counters without closing the connection. */
void tpc_net_reset_stats(tpc_net_t *net);

/* Close underlying file descriptors and reset `net`. Safe to call twice.
 */
void tpc_net_close(tpc_net_t *net);

/*
 * Cooperative lockstep flight multiplexer.
 *
 * Runs `n_tasks` independent protocol tasks in deterministic lockstep over
 * `net` under a strict baton (exactly one task runs at a time, in fixed
 * lane order), coalescing their per-flight send/receive buffers into one
 * transport exchange per round with zero framing overhead. Each task must
 * execute an identical flight sequence on both parties.
 */
typedef int (*tpc_net_mux_fn)(void *arg);

typedef struct {
    tpc_net_mux_fn fn;
    void *arg;
    void (*on_enter)(void *hook_ctx, size_t lane);
    void (*on_exit)(void *hook_ctx, size_t lane);
    void *hook_ctx;
} tpc_net_mux_task_t;

int tpc_net_mux_run(tpc_net_t *net, const tpc_net_mux_task_t *tasks,
                    size_t n_tasks);

/*
 * Monotonic clock for accounting: returns the active lane's virtual clock
 * when inside a multiplexed task (avoiding double-counting shared network
 * wait across lanes), or tpc_net_now_ns() otherwise.
 */
uint64_t tpc_net_mux_now_ns(const tpc_net_t *net);

#ifdef __cplusplus
}
#endif

#endif /* TPC_NET_H */
