/*
 * Two-party blocking TCP transport and in-process loopback pipe pair,
 * with per-round byte counters, a round counter, and an optional
 * user-space receive-side WAN link emulator.
 */

#define _POSIX_C_SOURCE 200809L

#include "net.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define TPC_NET_MUX_MAX_LANES 8U
#define TPC_NET_MUX_STACK_BYTES (512U * 1024U)
#define TPC_NET_MUX_SCRUB_BYTES (128U * 1024U)

typedef struct {
    uint64_t total_bytes_sent;
    uint64_t total_bytes_recv;
    uint64_t sync_rtts;
    uint64_t exchanges;
    uint64_t recv_after_send;
    uint64_t recv_calls;
    uint64_t send_calls;
} mux_net_ctr_t;

typedef struct {
    tpc_net_mux_t *mux;
    size_t idx;
    tpc_net_mux_task_t task;
    pthread_t tid;
    pthread_cond_t cv;
    int cond_inited;
    int thread_created;
    int abort_before_start;
    const void *tx;
    size_t tx_len;
    void *rx;
    size_t rx_len;
    int io_rc;
    int rc;
    int started;
    int done;
    mux_net_ctr_t ctr;
    uint64_t vclock_ns;
} mux_lane_t;

struct tpc_net_mux {
    tpc_net_t *net;
    pthread_mutex_t mu;
    pthread_cond_t sched_cv;
    int mu_inited;
    int sched_cv_inited;
    int turn;
    mux_lane_t lanes[TPC_NET_MUX_MAX_LANES];
    size_t n_lanes;
    int active_lane;
    int failed;
    uint64_t resume_start_ns;
};

static void mux_zeroize(void *ptr, size_t len)
{
    if (ptr != NULL && len > 0U) {
        memset(ptr, 0, len);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
        volatile uint8_t *p = (volatile uint8_t *)ptr;
        size_t i;
        for (i = 0U; i < len; i++) {
            p[i] = 0U;
        }
#endif
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void
mux_scrub_stack(void)
{
    uint8_t buf[TPC_NET_MUX_SCRUB_BYTES];
    mux_zeroize(buf, sizeof(buf));
}

static int mux_yield_io(tpc_net_mux_t *mux, const void *tx, size_t tx_len,
                        void *rx, size_t rx_len)
{
    mux_lane_t *lane;
    if (tx_len == 0U && rx_len == 0U) {
        return 0;
    }
    lane = &mux->lanes[mux->active_lane];
    lane->tx = tx;
    lane->tx_len = tx_len;
    lane->rx = rx;
    lane->rx_len = rx_len;
    lane->io_rc = 0;

    pthread_mutex_lock(&mux->mu);
    mux->turn = -1;
    pthread_cond_signal(&mux->sched_cv);
    while (mux->turn != (int)lane->idx) {
        pthread_cond_wait(&lane->cv, &mux->mu);
    }
    pthread_mutex_unlock(&mux->mu);

    return lane->io_rc;
}

#define TPC_NET_SOCK_BUF_BYTES (1024 * 1024)
#define TPC_NET_RETRY_SLEEP_NS (10ULL * 1000000ULL)
#define TPC_NET_NS_PER_SEC 1000000000ULL
#define TPC_NET_NS_PER_MS 1000000ULL
#define TPC_NET_BPS_PER_MBPS 1000000ULL

static void ignore_sigpipe_once(void)
{
    static int done = 0;
    if (!done) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_IGN;
        (void)sigaction(SIGPIPE, &sa, NULL);
        done = 1;
    }
}

static void net_init_struct(tpc_net_t *net, int rx_fd, int tx_fd,
                            int separate_fds, uint8_t party_id)
{
    memset(net, 0, sizeof(*net));
    net->rx_fd = rx_fd;
    net->tx_fd = tx_fd;
    net->separate_fds = separate_fds;
    net->party_id = party_id;
    net->recv_timeout_ms = TPC_NET_DEFAULT_RECV_TIMEOUT_MS;
}

static uint32_t effective_recv_timeout_ms(const tpc_net_t *net)
{
    return (net->recv_timeout_ms == 0U) ? TPC_NET_DEFAULT_RECV_TIMEOUT_MS
                                        : net->recv_timeout_ms;
}

static uint64_t recv_deadline_ns(const tpc_net_t *net)
{
    uint64_t now = tpc_net_now_ns();
    uint64_t timeout_ns =
        (uint64_t)effective_recv_timeout_ms(net) * TPC_NET_NS_PER_MS;
    if (now > UINT64_MAX - timeout_ns) {
        return UINT64_MAX;
    }
    return now + timeout_ns;
}

static int poll_wait_remaining(uint64_t deadline_ns, int *wait_ms_out)
{
    uint64_t now = tpc_net_now_ns();
    uint64_t rem_ns;
    uint64_t rem_ms;
    if (now >= deadline_ns) {
        return -1;
    }
    rem_ns = deadline_ns - now;
    rem_ms = (rem_ns + TPC_NET_NS_PER_MS - 1ULL) / TPC_NET_NS_PER_MS;
    if (rem_ms > (uint64_t)INT_MAX) {
        rem_ms = (uint64_t)INT_MAX;
    }
    *wait_ms_out = (int)rem_ms;
    return 0;
}

static int set_fd_nonblock(int fd, int enable, int *old_flags_out)
{
    int flags = fcntl(fd, F_GETFL, 0);
    int next;
    if (flags < 0) {
        return -1;
    }
    if (old_flags_out != NULL) {
        *old_flags_out = flags;
    }
    next = enable ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    if (next != flags && fcntl(fd, F_SETFL, next) < 0) {
        return -1;
    }
    return 0;
}

static void configure_tcp_socket(int fd)
{
    int one = 1;
    int buf = TPC_NET_SOCK_BUF_BYTES;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
}

static void store_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t load_le32(const uint8_t in[4])
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static uint64_t splitmix64_next(uint64_t *state)
{
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Uniform double in (0, 1). */
static double rng_open01(uint64_t *state)
{
    return ((double)(splitmix64_next(state) >> 11) + 0.5) *
           (1.0 / 9007199254740992.0);
}

static int link_is_active(const tpc_net_link_t *link)
{
    return link->delay_ns > 0ULL || link->bandwidth_bps > 0ULL ||
           link->jitter_ns > 0ULL;
}

static void sleep_until_ns(uint64_t target_ns)
{
    for (;;) {
        uint64_t now = tpc_net_now_ns();
        if (now >= target_ns) {
            return;
        }
#if defined(TIMER_ABSTIME)
        {
            struct timespec ts;
            ts.tv_sec = (time_t)(target_ns / TPC_NET_NS_PER_SEC);
            ts.tv_nsec = (long)(target_ns % TPC_NET_NS_PER_SEC);
            (void)clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts,
                                  NULL);
        }
#else
        {
            uint64_t rem = target_ns - now;
            struct timespec req;
            req.tv_sec = (time_t)(rem / TPC_NET_NS_PER_SEC);
            req.tv_nsec = (long)(rem % TPC_NET_NS_PER_SEC);
            (void)nanosleep(&req, NULL);
        }
#endif
    }
}

static void apply_rx_emulation(tpc_net_t *net, uint64_t t_arrive_ns,
                               uint64_t wire_bytes)
{
    uint64_t ready_ns;
    if (wire_bytes == 0ULL || !link_is_active(&net->rx_link)) {
        return;
    }
    ready_ns = tpc_net_link_deliver_ns(&net->rx_link, &net->rx_link_state,
                                       t_arrive_ns, wire_bytes);
    sleep_until_ns(ready_ns);
}

static int raw_send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *ptr = (const uint8_t *)buf;
    size_t sent = 0U;

    while (sent < len) {
        ssize_t n = write(fd, ptr + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int raw_recv_all(int fd, void *buf, size_t len,
                        uint64_t deadline_ns, uint64_t *first_byte_ns,
                        int *was_buffered)
{
    uint8_t *ptr = (uint8_t *)buf;
    size_t recvd = 0U;
    int old_flags = 0;
    int rc = 0;

    if (was_buffered != NULL) {
        *was_buffered = 0;
    }
    if (len == 0U) {
        return 0;
    }
    if (set_fd_nonblock(fd, 1, &old_flags) != 0) {
        return -1;
    }

    /* Check once before polling whether bytes were already buffered in the
     * receive queue (part of an in-flight unidirectional burst). */
    for (;;) {
        ssize_t n = read(fd, ptr, len);
        if (n > 0) {
            if (first_byte_ns != NULL) {
                *first_byte_ns = tpc_net_now_ns();
            }
            if (was_buffered != NULL) {
                *was_buffered = 1;
            }
            recvd = (size_t)n;
            break;
        }
        if (n == 0) {
            rc = -1;
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        rc = -1;
        break;
    }

    while (rc == 0 && recvd < len) {
        struct pollfd pfd;
        int wait_ms;
        int pr;
        ssize_t n;

        if (poll_wait_remaining(deadline_ns, &wait_ms) != 0) {
            errno = ETIMEDOUT;
            rc = -1;
            break;
        }
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -1;
            break;
        }
        if (pr == 0) {
            errno = ETIMEDOUT;
            rc = -1;
            break;
        }
        if (pfd.revents & POLLNVAL) {
            rc = -1;
            break;
        }
        n = read(fd, ptr + recvd, len - recvd);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN ||
                errno == EWOULDBLOCK) {
                continue;
            }
            rc = -1;
            break;
        }
        if (n == 0) {
            rc = -1;
            break;
        }
        if (recvd == 0U && first_byte_ns != NULL) {
            *first_byte_ns = tpc_net_now_ns();
        }
        recvd += (size_t)n;
    }

    {
        int saved_errno = errno;
        (void)fcntl(fd, F_SETFL, old_flags);
        errno = saved_errno;
    }
    return rc;
}

static void record_send_bytes(tpc_net_t *net, uint64_t payload_bytes,
                              uint64_t wire_bytes)
{
    net->total_bytes_sent += wire_bytes;
    net->cur_round_sent += wire_bytes;
    net->total_payload_bytes_sent += payload_bytes;
    net->cur_round_payload_sent += payload_bytes;
    net->total_wire_bytes_sent += wire_bytes;
    net->cur_round_wire_sent += wire_bytes;
}

static void record_recv_bytes(tpc_net_t *net, uint64_t payload_bytes,
                              uint64_t wire_bytes)
{
    net->total_bytes_recv += wire_bytes;
    net->cur_round_recv += wire_bytes;
    net->total_payload_bytes_recv += payload_bytes;
    net->cur_round_payload_recv += payload_bytes;
    net->total_wire_bytes_recv += wire_bytes;
    net->cur_round_wire_recv += wire_bytes;
}

uint64_t tpc_net_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * TPC_NET_NS_PER_SEC + (uint64_t)ts.tv_nsec;
}

int tpc_net_profile_from_name(const char *name, tpc_net_profile_t *out)
{
    if (name == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (strcmp(name, "lan") == 0 || strcmp(name, "none") == 0) {
        return 0;
    }
    if (strcmp(name, "wan50") == 0) {
        out->p0_to_p1.delay_ns = 25ULL * TPC_NET_NS_PER_MS;
        out->p0_to_p1.bandwidth_bps = 400ULL * TPC_NET_BPS_PER_MBPS;
        out->p1_to_p0.delay_ns = 25ULL * TPC_NET_NS_PER_MS;
        out->p1_to_p0.bandwidth_bps = 400ULL * TPC_NET_BPS_PER_MBPS;
        return 0;
    }
    if (strcmp(name, "mobile") == 0) {
        out->p0_to_p1.delay_ns = 50ULL * TPC_NET_NS_PER_MS;
        out->p0_to_p1.bandwidth_bps = 50ULL * TPC_NET_BPS_PER_MBPS;
        out->p1_to_p0.delay_ns = 50ULL * TPC_NET_NS_PER_MS;
        out->p1_to_p0.bandwidth_bps = 200ULL * TPC_NET_BPS_PER_MBPS;
        return 0;
    }
    return -1;
}

int tpc_net_profile_from_env(tpc_net_profile_t *out)
{
    const char *env;
    if (out == NULL) {
        return -1;
    }
    env = getenv(TPC_NET_PROFILE_ENV);
    if (env == NULL || env[0] == '\0') {
        return tpc_net_profile_from_name("lan", out);
    }
    return tpc_net_profile_from_name(env, out);
}

uint64_t tpc_net_ser_ns(uint64_t wire_bytes, uint64_t bps)
{
    if (bps == 0ULL || wire_bytes == 0ULL) {
        return 0ULL;
    }
    if (wire_bytes <= (UINT64_MAX - (bps - 1ULL)) / 8000000000ULL) {
        return (wire_bytes * 8000000000ULL + bps - 1ULL) / bps;
    }
    return (uint64_t)ceil((double)wire_bytes * 8.0e9 / (double)bps);
}

void tpc_net_link_state_init(tpc_net_link_state_t *st, uint64_t seed,
                             uint8_t src_id, uint8_t dst_id)
{
    uint64_t mix;
    if (st == NULL) {
        return;
    }
    st->busy_until_ns = 0ULL;
    st->last_ready_ns = 0ULL;
    mix = seed ^ ((((uint64_t)src_id << 8) | (uint64_t)dst_id) *
                  0xD1B54A32D192ED03ULL);
    st->rng_state = splitmix64_next(&mix);
}

uint64_t tpc_net_link_deliver_ns(const tpc_net_link_t *link,
                                 tpc_net_link_state_t *st,
                                 uint64_t t_send_ns, uint64_t wire_bytes)
{
    uint64_t start;
    uint64_t busy_until;
    uint64_t prop;
    uint64_t ready;

    if (link == NULL || st == NULL) {
        return t_send_ns;
    }

    start =
        (t_send_ns > st->busy_until_ns) ? t_send_ns : st->busy_until_ns;
    busy_until = start + tpc_net_ser_ns(wire_bytes, link->bandwidth_bps);
    st->busy_until_ns = busy_until;

    prop = link->delay_ns;
    if (link->jitter_ns > 0ULL) {
        /* Box-Muller transform: one standard normal sample. */
        double u1 = rng_open01(&st->rng_state);
        double u2 = rng_open01(&st->rng_state);
        double z = sqrt(-2.0 * log(u1)) * cos(6.283185307179586 * u2);
        double d = (double)link->delay_ns + z * (double)link->jitter_ns;
        prop = (d <= 0.0) ? 0ULL : (uint64_t)llround(d);
    }

    ready = busy_until + prop;
    if (ready < st->last_ready_ns) {
        ready = st->last_ready_ns;
    }
    st->last_ready_ns = ready;
    return ready;
}

int tpc_net_set_rx_link(tpc_net_t *net, const tpc_net_link_t *link)
{
    uint8_t src_id;
    if (net == NULL) {
        return -1;
    }
    if (link == NULL) {
        memset(&net->rx_link, 0, sizeof(net->rx_link));
    } else {
        net->rx_link = *link;
    }
    src_id = (net->party_id == 0U) ? 1U : 0U;
    tpc_net_link_state_init(&net->rx_link_state, net->rx_link.seed, src_id,
                            net->party_id);
    return 0;
}

int tpc_net_set_profile(tpc_net_t *net, const tpc_net_profile_t *profile)
{
    const tpc_net_link_t *rx;
    if (net == NULL || profile == NULL || net->party_id > 1U) {
        return -1;
    }
    rx = (net->party_id == 0U) ? &profile->p1_to_p0 : &profile->p0_to_p1;
    return tpc_net_set_rx_link(net, rx);
}

int tpc_net_set_profile_name(tpc_net_t *net, const char *name)
{
    tpc_net_profile_t profile;
    if (tpc_net_profile_from_name(name, &profile) != 0) {
        return -1;
    }
    return tpc_net_set_profile(net, &profile);
}

int tpc_net_set_profile_env(tpc_net_t *net)
{
    tpc_net_profile_t profile;
    if (tpc_net_profile_from_env(&profile) != 0) {
        return -1;
    }
    return tpc_net_set_profile(net, &profile);
}

int tpc_net_set_recv_timeout(tpc_net_t *net, uint32_t timeout_ms)
{
    if (net == NULL) {
        return -1;
    }
    net->recv_timeout_ms =
        (timeout_ms == 0U) ? TPC_NET_DEFAULT_RECV_TIMEOUT_MS : timeout_ms;
    return 0;
}

int tpc_net_tcp_listen(const char *bind_host, uint16_t port,
                       int *listen_fd_out, uint16_t *bound_port_out)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *ai;
    char port_str[16];
    int fd = -1;
    int one = 1;

    if (listen_fd_out == NULL) {
        return -1;
    }
    ignore_sigpipe_once();

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    snprintf(port_str, sizeof(port_str), "%u", (unsigned int)port);
    if (getaddrinfo(bind_host, port_str, &hints, &res) != 0) {
        return -1;
    }

    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 &&
            listen(fd, 8) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        return -1;
    }

    if (bound_port_out != NULL) {
        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        if (getsockname(fd, (struct sockaddr *)&ss, &slen) != 0) {
            close(fd);
            return -1;
        }
        if (ss.ss_family == AF_INET) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *)&ss;
            *bound_port_out = ntohs(s4->sin_port);
        } else if (ss.ss_family == AF_INET6) {
            const struct sockaddr_in6 *s6 =
                (const struct sockaddr_in6 *)&ss;
            *bound_port_out = ntohs(s6->sin6_port);
        } else {
            close(fd);
            return -1;
        }
    }

    *listen_fd_out = fd;
    return 0;
}

int tpc_net_tcp_accept(tpc_net_t *net, int listen_fd, uint8_t party_id)
{
    int conn_fd;

    if (net == NULL || listen_fd < 0) {
        return -1;
    }
    ignore_sigpipe_once();

    for (;;) {
        conn_fd = accept(listen_fd, NULL, NULL);
        if (conn_fd >= 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }

    configure_tcp_socket(conn_fd);
    net_init_struct(net, conn_fd, conn_fd, 0, party_id);
    if (tpc_net_set_profile_env(net) != 0) {
        tpc_net_close(net);
        return -1;
    }
    return 0;
}

int tpc_net_tcp_server(tpc_net_t *net, const char *bind_host,
                       uint16_t port, uint8_t party_id)
{
    int listen_fd = -1;
    int rc;

    if (tpc_net_tcp_listen(bind_host, port, &listen_fd, NULL) != 0) {
        return -1;
    }
    rc = tpc_net_tcp_accept(net, listen_fd, party_id);
    close(listen_fd);
    return rc;
}

int tpc_net_tcp_connect(tpc_net_t *net, const char *host, uint16_t port,
                        uint8_t party_id, uint32_t timeout_ms)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    uint64_t deadline_ns;
    int conn_fd = -1;

    if (net == NULL || host == NULL) {
        return -1;
    }
    ignore_sigpipe_once();

    if (timeout_ms == 0U) {
        timeout_ms = TPC_NET_DEFAULT_CONNECT_TIMEOUT_MS;
    }
    deadline_ns = tpc_net_now_ns() + (uint64_t)timeout_ms * 1000000ULL;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    snprintf(port_str, sizeof(port_str), "%u", (unsigned int)port);
    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return -1;
    }

    for (;;) {
        struct addrinfo *ai;
        int retryable = 0;

        for (ai = res; ai != NULL; ai = ai->ai_next) {
            int fd =
                socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (fd < 0) {
                continue;
            }
            if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
                conn_fd = fd;
                break;
            }
            if (errno == ECONNREFUSED || errno == EAGAIN ||
                errno == EINTR || errno == ETIMEDOUT) {
                retryable = 1;
            }
            close(fd);
        }

        if (conn_fd >= 0) {
            break;
        }
        if (!retryable || tpc_net_now_ns() >= deadline_ns) {
            break;
        }
        {
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = (long)TPC_NET_RETRY_SLEEP_NS;
            (void)nanosleep(&ts, NULL);
        }
    }

    freeaddrinfo(res);
    if (conn_fd < 0) {
        return -1;
    }

    configure_tcp_socket(conn_fd);
    net_init_struct(net, conn_fd, conn_fd, 0, party_id);
    if (tpc_net_set_profile_env(net) != 0) {
        tpc_net_close(net);
        return -1;
    }
    return 0;
}

int tpc_net_loopback_pair(tpc_net_t *p0, tpc_net_t *p1)
{
    int p0_to_p1[2] = {-1, -1};
    int p1_to_p0[2] = {-1, -1};

    if (p0 == NULL || p1 == NULL) {
        return -1;
    }
    ignore_sigpipe_once();

    if (pipe(p0_to_p1) != 0) {
        return -1;
    }
    if (pipe(p1_to_p0) != 0) {
        close(p0_to_p1[0]);
        close(p0_to_p1[1]);
        return -1;
    }

    net_init_struct(p0, p1_to_p0[0], p0_to_p1[1], 1, 0U);
    net_init_struct(p1, p0_to_p1[0], p1_to_p0[1], 1, 1U);
    if (tpc_net_set_profile_env(p0) != 0 ||
        tpc_net_set_profile_env(p1) != 0) {
        tpc_net_close(p0);
        tpc_net_close(p1);
        return -1;
    }
    return 0;
}

int tpc_net_send(tpc_net_t *net, const void *buf, size_t len)
{
    if (net == NULL || net->tx_fd < 0 || (len > 0U && buf == NULL)) {
        return -1;
    }
    if (net->mux != NULL && net->mux->active_lane >= 0) {
        return mux_yield_io(net->mux, buf, len, NULL, 0U);
    }
    if (raw_send_all(net->tx_fd, buf, len) != 0) {
        return -1;
    }
    if (len > 0U) {
        net->send_calls++;
        net->tx_since_rx = 1U;
    }
    record_send_bytes(net, (uint64_t)len, (uint64_t)len);
    return 0;
}

int tpc_net_recv(tpc_net_t *net, void *buf, size_t len)
{
    uint64_t t_arrive = 0ULL;
    uint64_t deadline_ns;
    int was_buffered = 0;

    if (net == NULL || net->rx_fd < 0 || (len > 0U && buf == NULL)) {
        return -1;
    }
    if (net->mux != NULL && net->mux->active_lane >= 0) {
        return mux_yield_io(net->mux, NULL, 0U, buf, len);
    }
    deadline_ns = recv_deadline_ns(net);
    if (raw_recv_all(net->rx_fd, buf, len, deadline_ns, &t_arrive,
                     &was_buffered) != 0) {
        return -1;
    }
    {
        uint64_t t_emul = t_arrive;
        if (!net->tx_since_rx && was_buffered &&
            net->rx_link_state.last_ready_ns > 0ULL) {
            t_emul = (t_arrive > net->rx_link.delay_ns)
                         ? (t_arrive - net->rx_link.delay_ns)
                         : 0ULL;
        }
        apply_rx_emulation(net, t_emul, (uint64_t)len);
    }
    if (len > 0U) {
        net->recv_calls++;
        if (net->tx_since_rx) {
            net->sync_rtts++;
            net->recv_after_send++;
            net->tx_since_rx = 0U;
        }
    }
    record_recv_bytes(net, (uint64_t)len, (uint64_t)len);
    return 0;
}

int tpc_net_send_frame(tpc_net_t *net, const void *buf, size_t len)
{
    uint8_t hdr[TPC_NET_FRAME_HDR_BYTES];
    uint64_t wire_bytes;

    if (net == NULL || net->tx_fd < 0 || len > TPC_NET_MAX_FRAME_BYTES ||
        (len > 0U && buf == NULL)) {
        return -1;
    }
    store_le32(hdr, (uint32_t)len);
    if (raw_send_all(net->tx_fd, hdr, sizeof(hdr)) != 0) {
        return -1;
    }
    if (len > 0U && raw_send_all(net->tx_fd, buf, len) != 0) {
        return -1;
    }
    net->send_calls++;
    net->tx_since_rx = 1U;
    wire_bytes = (uint64_t)sizeof(hdr) + (uint64_t)len;
    record_send_bytes(net, (uint64_t)len, wire_bytes);
    return 0;
}

int tpc_net_recv_frame(tpc_net_t *net, void *buf, size_t cap,
                       size_t *len_out)
{
    uint8_t hdr[TPC_NET_FRAME_HDR_BYTES];
    uint64_t t_arrive = 0ULL;
    uint64_t deadline_ns;
    uint64_t wire_bytes;
    size_t len;

    if (net == NULL || net->rx_fd < 0 || (cap > 0U && buf == NULL)) {
        return -1;
    }
    deadline_ns = recv_deadline_ns(net);
    if (raw_recv_all(net->rx_fd, hdr, sizeof(hdr), deadline_ns, &t_arrive,
                     NULL) != 0) {
        return -1;
    }
    len = (size_t)load_le32(hdr);
    if (len > TPC_NET_MAX_FRAME_BYTES || len > cap) {
        return -1;
    }
    if (len > 0U &&
        raw_recv_all(net->rx_fd, buf, len, deadline_ns, NULL, NULL) != 0) {
        return -1;
    }
    wire_bytes = (uint64_t)sizeof(hdr) + (uint64_t)len;
    apply_rx_emulation(net, t_arrive, wire_bytes);
    net->recv_calls++;
    if (net->tx_since_rx) {
        net->sync_rtts++;
        net->recv_after_send++;
        net->tx_since_rx = 0U;
    }
    record_recv_bytes(net, (uint64_t)len, wire_bytes);
    if (len_out != NULL) {
        *len_out = len;
    }
    return 0;
}

void tpc_net_end_round(tpc_net_t *net, tpc_net_round_stats_t *stats_out)
{
    tpc_net_round_stats_t st;
    if (net == NULL) {
        return;
    }
    st.bytes_sent = net->cur_round_sent;
    st.bytes_recv = net->cur_round_recv;
    st.payload_bytes_sent = net->cur_round_payload_sent;
    st.payload_bytes_recv = net->cur_round_payload_recv;
    st.wire_bytes_sent = net->cur_round_wire_sent;
    st.wire_bytes_recv = net->cur_round_wire_recv;
    if (net->round_count < TPC_NET_MAX_ROUNDS) {
        net->rounds[net->round_count] = st;
        net->rounds_recorded = (size_t)(net->round_count + 1U);
    }
    net->round_count++;
    net->cur_round_sent = 0ULL;
    net->cur_round_recv = 0ULL;
    net->cur_round_payload_sent = 0ULL;
    net->cur_round_payload_recv = 0ULL;
    net->cur_round_wire_sent = 0ULL;
    net->cur_round_wire_recv = 0ULL;
    if (stats_out != NULL) {
        *stats_out = st;
    }
}

int tpc_net_exchange(tpc_net_t *net, const void *send_buf, size_t send_len,
                     void *recv_buf, size_t recv_len)
{
    const uint8_t *sptr = (const uint8_t *)send_buf;
    uint8_t *rptr = (uint8_t *)recv_buf;
    size_t sent = 0U;
    size_t recvd = 0U;
    uint64_t t_arrive = 0ULL;
    uint64_t deadline_ns;
    int have_t_arrive = 0;
    int rx_old_flags = 0;
    int tx_old_flags = 0;
    int rc = 0;

    if (net == NULL || net->rx_fd < 0 || net->tx_fd < 0) {
        return -1;
    }
    if ((send_len > 0U && send_buf == NULL) ||
        (recv_len > 0U && recv_buf == NULL)) {
        return -1;
    }
    if (net->mux != NULL && net->mux->active_lane >= 0) {
        return mux_yield_io(net->mux, send_buf, send_len, recv_buf,
                            recv_len);
    }

    if (set_fd_nonblock(net->rx_fd, 1, &rx_old_flags) != 0) {
        return -1;
    }
    if (net->separate_fds) {
        if (set_fd_nonblock(net->tx_fd, 1, &tx_old_flags) != 0) {
            (void)fcntl(net->rx_fd, F_SETFL, rx_old_flags);
            return -1;
        }
    }

    deadline_ns = recv_deadline_ns(net);

    while (sent < send_len || recvd < recv_len) {
        struct pollfd pfds[2];
        nfds_t nfds = 0;
        int rx_slot = -1;
        int tx_slot = -1;
        int wait_ms;
        int pr;

        if (poll_wait_remaining(deadline_ns, &wait_ms) != 0) {
            errno = ETIMEDOUT;
            rc = -1;
            break;
        }

        if (!net->separate_fds) {
            pfds[0].fd = net->rx_fd;
            pfds[0].events = 0;
            pfds[0].revents = 0;
            if (recvd < recv_len) {
                pfds[0].events = (short)(pfds[0].events | POLLIN);
                rx_slot = 0;
            }
            if (sent < send_len) {
                pfds[0].events = (short)(pfds[0].events | POLLOUT);
                tx_slot = 0;
            }
            nfds = 1;
        } else {
            if (recvd < recv_len) {
                rx_slot = (int)nfds;
                pfds[nfds].fd = net->rx_fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
            if (sent < send_len) {
                tx_slot = (int)nfds;
                pfds[nfds].fd = net->tx_fd;
                pfds[nfds].events = POLLOUT;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        pr = poll(pfds, nfds, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -1;
            break;
        }
        if (pr == 0) {
            errno = ETIMEDOUT;
            rc = -1;
            break;
        }
        if ((rx_slot >= 0 && (pfds[rx_slot].revents & POLLNVAL)) ||
            (tx_slot >= 0 && (pfds[tx_slot].revents & POLLNVAL))) {
            rc = -1;
            break;
        }

        if (rx_slot >= 0 &&
            (pfds[rx_slot].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = read(net->rx_fd, rptr + recvd, recv_len - recvd);
            if (n > 0) {
                if (!have_t_arrive) {
                    t_arrive = tpc_net_now_ns();
                    have_t_arrive = 1;
                }
                recvd += (size_t)n;
            } else if (n == 0) {
                rc = -1;
                break;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK &&
                       errno != EINTR) {
                rc = -1;
                break;
            }
        }

        if (tx_slot >= 0 &&
            (pfds[tx_slot].revents & (POLLOUT | POLLERR | POLLHUP))) {
            ssize_t n = write(net->tx_fd, sptr + sent, send_len - sent);
            if (n > 0) {
                sent += (size_t)n;
            } else if (n == 0) {
                rc = -1;
                break;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK &&
                       errno != EINTR) {
                rc = -1;
                break;
            }
        }
    }

    {
        int saved_errno = errno;
        (void)fcntl(net->rx_fd, F_SETFL, rx_old_flags);
        if (net->separate_fds) {
            (void)fcntl(net->tx_fd, F_SETFL, tx_old_flags);
        }
        errno = saved_errno;
    }

    if (rc == 0 && recvd > 0U) {
        apply_rx_emulation(net, t_arrive, (uint64_t)recvd);
    }

    record_send_bytes(net, (uint64_t)sent, (uint64_t)sent);
    record_recv_bytes(net, (uint64_t)recvd, (uint64_t)recvd);

    if (rc == 0) {
        if (sent > 0U) {
            net->send_calls++;
            net->tx_since_rx = 1U;
        }
        if (recvd > 0U) {
            net->recv_calls++;
            if (sent > 0U) {
                net->exchanges++;
                net->sync_rtts++;
                net->tx_since_rx = 0U;
            } else if (net->tx_since_rx) {
                net->recv_after_send++;
                net->sync_rtts++;
                net->tx_since_rx = 0U;
            }
        }
        tpc_net_end_round(net, NULL);
    }
    return rc;
}

void tpc_net_reset_stats(tpc_net_t *net)
{
    if (net == NULL) {
        return;
    }
    net->total_bytes_sent = 0ULL;
    net->total_bytes_recv = 0ULL;
    net->total_payload_bytes_sent = 0ULL;
    net->total_payload_bytes_recv = 0ULL;
    net->total_wire_bytes_sent = 0ULL;
    net->total_wire_bytes_recv = 0ULL;
    net->tx_since_rx = 0U;
    net->sync_rtts = 0ULL;
    net->exchanges = 0ULL;
    net->recv_after_send = 0ULL;
    net->recv_calls = 0ULL;
    net->send_calls = 0ULL;
    net->round_count = 0ULL;
    net->cur_round_sent = 0ULL;
    net->cur_round_recv = 0ULL;
    net->cur_round_payload_sent = 0ULL;
    net->cur_round_payload_recv = 0ULL;
    net->cur_round_wire_sent = 0ULL;
    net->cur_round_wire_recv = 0ULL;
    net->rounds_recorded = 0U;
    memset(net->rounds, 0, sizeof(net->rounds));
}

void tpc_net_close(tpc_net_t *net)
{
    if (net == NULL) {
        return;
    }
    if (net->rx_fd >= 0) {
        close(net->rx_fd);
    }
    if (net->separate_fds && net->tx_fd >= 0 && net->tx_fd != net->rx_fd) {
        close(net->tx_fd);
    }
    net->rx_fd = -1;
    net->tx_fd = -1;
    net->separate_fds = 0;
}

static void mux_ctr_save(const tpc_net_t *net, mux_net_ctr_t *out)
{
    out->total_bytes_sent = net->total_bytes_sent;
    out->total_bytes_recv = net->total_bytes_recv;
    out->sync_rtts = net->sync_rtts;
    out->exchanges = net->exchanges;
    out->recv_after_send = net->recv_after_send;
    out->recv_calls = net->recv_calls;
    out->send_calls = net->send_calls;
}

static void mux_ctr_load(tpc_net_t *net, const mux_net_ctr_t *in)
{
    net->total_bytes_sent = in->total_bytes_sent;
    net->total_bytes_recv = in->total_bytes_recv;
    net->sync_rtts = in->sync_rtts;
    net->exchanges = in->exchanges;
    net->recv_after_send = in->recv_after_send;
    net->recv_calls = in->recv_calls;
    net->send_calls = in->send_calls;
}

static void *mux_lane_main(void *arg)
{
    mux_lane_t *lane = (mux_lane_t *)arg;
    tpc_net_mux_t *mux = lane->mux;
    int run_task = 0;

    pthread_mutex_lock(&mux->mu);
    while (mux->turn != (int)lane->idx) {
        pthread_cond_wait(&lane->cv, &mux->mu);
    }
    run_task = !lane->abort_before_start;
    pthread_mutex_unlock(&mux->mu);

    if (run_task) {
        lane->rc = lane->task.fn(lane->task.arg);
        mux_scrub_stack();
    }

    pthread_mutex_lock(&mux->mu);
    lane->done = 1;
    mux->turn = -1;
    pthread_cond_signal(&mux->sched_cv);
    pthread_mutex_unlock(&mux->mu);
    return NULL;
}

static void mux_resume_lane(tpc_net_mux_t *mux, size_t idx)
{
    tpc_net_t *net = mux->net;
    mux_lane_t *lane = &mux->lanes[idx];
    mux_net_ctr_t real_ctr;
    uint64_t t0;
    uint64_t t1;

    mux_ctr_save(net, &real_ctr);
    mux_ctr_load(net, &lane->ctr);
    mux->active_lane = (int)idx;
    if (lane->task.on_enter != NULL) {
        lane->task.on_enter(lane->task.hook_ctx, idx);
    }
    t0 = tpc_net_now_ns();
    mux->resume_start_ns = t0;

    pthread_mutex_lock(&mux->mu);
    mux->turn = (int)idx;
    pthread_cond_signal(&lane->cv);
    while (mux->turn != -1) {
        pthread_cond_wait(&mux->sched_cv, &mux->mu);
    }
    pthread_mutex_unlock(&mux->mu);

    t1 = tpc_net_now_ns();
    if (t1 > t0) {
        lane->vclock_ns += (t1 - t0);
    }
    mux->resume_start_ns = 0ULL;
    if (lane->task.on_exit != NULL) {
        lane->task.on_exit(lane->task.hook_ctx, idx);
    }
    mux->active_lane = -1;
    mux_ctr_load(net, &real_ctr);
}

static void mux_abort_unstarted_lane(tpc_net_mux_t *mux, size_t idx)
{
    mux_lane_t *lane = &mux->lanes[idx];
    pthread_mutex_lock(&mux->mu);
    lane->abort_before_start = 1;
    mux->turn = (int)idx;
    pthread_cond_signal(&lane->cv);
    while (mux->turn != -1) {
        pthread_cond_wait(&mux->sched_cv, &mux->mu);
    }
    pthread_mutex_unlock(&mux->mu);
}

static size_t mux_page_size(void)
{
    long ps_l = sysconf(_SC_PAGESIZE);
    return (ps_l > 0L) ? (size_t)ps_l : 4096U;
}

static size_t mux_thread_stack_size(void)
{
    size_t sz = TPC_NET_MUX_STACK_BYTES;
    size_t ps = mux_page_size();
#ifdef _SC_THREAD_STACK_MIN
    long min_l = sysconf(_SC_THREAD_STACK_MIN);
    if (min_l > 0L && (size_t)min_l > sz) {
        sz = (size_t)min_l;
    }
#endif
    return (sz + ps - 1U) & ~(ps - 1U);
}

static int mux_grow_buf(uint8_t **buf, size_t *cap, size_t need)
{
    uint8_t *nb;
    if (need <= *cap) {
        return 0;
    }
    nb = (uint8_t *)malloc(need);
    if (nb == NULL) {
        return -1;
    }
    mux_zeroize(*buf, *cap);
    free(*buf);
    *buf = nb;
    *cap = need;
    return 0;
}

uint64_t tpc_net_mux_now_ns(const tpc_net_t *net)
{
    if (net != NULL && net->mux != NULL && net->mux->active_lane >= 0) {
        const mux_lane_t *lane = &net->mux->lanes[net->mux->active_lane];
        uint64_t now = tpc_net_now_ns();
        uint64_t delta = (net->mux->resume_start_ns > 0ULL &&
                          now > net->mux->resume_start_ns)
                             ? (now - net->mux->resume_start_ns)
                             : 0ULL;
        return lane->vclock_ns + delta;
    }
    return tpc_net_now_ns();
}

int tpc_net_mux_run(tpc_net_t *net, const tpc_net_mux_task_t *tasks,
                    size_t n_tasks)
{
    tpc_net_mux_t *mux = NULL;
    pthread_attr_t attr;
    int attr_inited = 0;
    uint8_t *tx_buf = NULL;
    size_t tx_cap = 0U;
    uint8_t *rx_buf = NULL;
    size_t rx_cap = 0U;
    uint64_t t_init;
#ifdef TPC_TESTING
    uint64_t mux_round = 0ULL;
#endif
    size_t i;
    int rc = -1;

    if (net == NULL || tasks == NULL || n_tasks == 0U ||
        n_tasks > TPC_NET_MUX_MAX_LANES || net->mux != NULL) {
        return -1;
    }
    if (n_tasks == 1U) {
        return tasks[0].fn(tasks[0].arg);
    }

    mux = (tpc_net_mux_t *)calloc(1U, sizeof(*mux));
    if (mux == NULL) {
        return -1;
    }
    mux->net = net;
    mux->n_lanes = n_tasks;
    mux->active_lane = -1;
    mux->turn = -1;
    t_init = tpc_net_now_ns();

    if (pthread_mutex_init(&mux->mu, NULL) != 0) {
        goto cleanup;
    }
    mux->mu_inited = 1;
    if (pthread_cond_init(&mux->sched_cv, NULL) != 0) {
        goto cleanup;
    }
    mux->sched_cv_inited = 1;

    if (pthread_attr_init(&attr) != 0) {
        goto cleanup;
    }
    attr_inited = 1;
    if (pthread_attr_setstacksize(&attr, mux_thread_stack_size()) != 0 ||
        pthread_attr_setguardsize(&attr, mux_page_size()) != 0) {
        goto cleanup;
    }

    net->mux = mux;

    for (i = 0U; i < n_tasks; i++) {
        mux_lane_t *lane = &mux->lanes[i];
        lane->mux = mux;
        lane->idx = i;
        lane->task = tasks[i];
        lane->vclock_ns = t_init;
        if (pthread_cond_init(&lane->cv, NULL) != 0) {
            goto cleanup;
        }
        lane->cond_inited = 1;
        if (pthread_create(&lane->tid, &attr, mux_lane_main, lane) != 0) {
            goto cleanup;
        }
        lane->thread_created = 1;
    }

    pthread_attr_destroy(&attr);
    attr_inited = 0;

    for (;;) {
        size_t active_cnt = 0U;
        size_t total_tx = 0U;
        size_t total_rx = 0U;
        size_t tx_lanes = 0U;
        size_t rx_lanes = 0U;
        size_t sole_tx = 0U;
        size_t sole_rx = 0U;
        size_t primary = n_tasks;
        const void *wire_tx = NULL;
        void *wire_rx = NULL;
        mux_net_ctr_t pre_io;
        uint64_t t_io0;
        uint64_t t_io1;
        int io_rc;

        for (i = 0U; i < n_tasks; i++) {
            if (mux->failed) {
                break;
            }
            if (!mux->lanes[i].done) {
                mux->lanes[i].started = 1;
                mux_resume_lane(mux, i);
                if (mux->lanes[i].done && mux->lanes[i].rc != 0) {
                    mux->failed = 1;
                }
            }
        }

        if (mux->failed) {
            goto cleanup;
        }

        for (i = 0U; i < n_tasks; i++) {
            if (!mux->lanes[i].done) {
                active_cnt++;
                total_tx += mux->lanes[i].tx_len;
                total_rx += mux->lanes[i].rx_len;
                if (mux->lanes[i].tx_len > 0U) {
                    tx_lanes++;
                    sole_tx = i;
                }
                if (mux->lanes[i].rx_len > 0U) {
                    rx_lanes++;
                    sole_rx = i;
                }
                if (primary == n_tasks && (mux->lanes[i].tx_len > 0U ||
                                           mux->lanes[i].rx_len > 0U)) {
                    primary = i;
                }
            }
        }
        if (active_cnt == 0U) {
            rc = 0;
            break;
        }

        if (total_tx > 0U) {
            if (tx_lanes == 1U) {
                wire_tx = mux->lanes[sole_tx].tx;
            } else {
                size_t off = 0U;
                if (mux_grow_buf(&tx_buf, &tx_cap, total_tx) != 0) {
                    mux->failed = 1;
                    goto cleanup;
                }
                for (i = 0U; i < n_tasks; i++) {
                    if (!mux->lanes[i].done && mux->lanes[i].tx_len > 0U) {
                        memcpy(tx_buf + off, mux->lanes[i].tx,
                               mux->lanes[i].tx_len);
                        off += mux->lanes[i].tx_len;
                    }
                }
                wire_tx = tx_buf;
            }
        }

        if (total_rx > 0U) {
            if (rx_lanes == 1U) {
                wire_rx = mux->lanes[sole_rx].rx;
            } else {
                if (mux_grow_buf(&rx_buf, &rx_cap, total_rx) != 0) {
                    mux->failed = 1;
                    goto cleanup;
                }
                wire_rx = rx_buf;
            }
        }

        mux_ctr_save(net, &pre_io);
        t_io0 = tpc_net_now_ns();
#ifdef TPC_TESTING
        if (net->test_rush_fn != NULL) {
            void *txp[TPC_NET_MUX_MAX_LANES];
            size_t txl[TPC_NET_MUX_MAX_LANES];
            void *rxp[TPC_NET_MUX_MAX_LANES];
            size_t rxl[TPC_NET_MUX_MAX_LANES];
            size_t off = 0U;
            io_rc = tpc_net_exchange(net, NULL, 0U, wire_rx, total_rx);
            for (i = 0U; i < n_tasks; i++) {
                int live = !mux->lanes[i].done;
                txp[i] = live ? (void *)(uintptr_t)mux->lanes[i].tx : NULL;
                txl[i] = live ? mux->lanes[i].tx_len : 0U;
                rxl[i] = live ? mux->lanes[i].rx_len : 0U;
                rxp[i] = NULL;
                if (live && rxl[i] > 0U) {
                    rxp[i] = (rx_lanes > 1U) ? (void *)(rx_buf + off)
                                             : mux->lanes[i].rx;
                    off += rxl[i];
                }
            }
            if (io_rc == 0) {
                net->test_rush_fn(net->test_rush_ctx, mux_round, n_tasks,
                                  txp, txl, rxp, rxl);
                if (total_tx > 0U && tx_lanes > 1U) {
                    off = 0U;
                    for (i = 0U; i < n_tasks; i++) {
                        if (!mux->lanes[i].done &&
                            mux->lanes[i].tx_len > 0U) {
                            memcpy(tx_buf + off, mux->lanes[i].tx,
                                   mux->lanes[i].tx_len);
                            off += mux->lanes[i].tx_len;
                        }
                    }
                }
                io_rc = tpc_net_exchange(net, wire_tx, total_tx, NULL, 0U);
            }
        } else {
            io_rc = tpc_net_exchange(net, wire_tx, total_tx, wire_rx,
                                     total_rx);
        }
        mux_round++;
#else
        io_rc =
            tpc_net_exchange(net, wire_tx, total_tx, wire_rx, total_rx);
#endif
        t_io1 = tpc_net_now_ns();

        if (io_rc != 0) {
            mux->failed = 1;
            goto cleanup;
        }

        if (total_rx > 0U && rx_lanes > 1U) {
            size_t off = 0U;
            for (i = 0U; i < n_tasks; i++) {
                if (!mux->lanes[i].done && mux->lanes[i].rx_len > 0U) {
                    memcpy(mux->lanes[i].rx, rx_buf + off,
                           mux->lanes[i].rx_len);
                    off += mux->lanes[i].rx_len;
                }
            }
        }

        {
            uint64_t d_rtt = net->sync_rtts - pre_io.sync_rtts;
            uint64_t d_exch = net->exchanges - pre_io.exchanges;
            uint64_t d_ras = net->recv_after_send - pre_io.recv_after_send;
            uint64_t d_rc = net->recv_calls - pre_io.recv_calls;
            uint64_t d_sc = net->send_calls - pre_io.send_calls;
            uint64_t d_ns = (t_io1 > t_io0) ? (t_io1 - t_io0) : 0ULL;
            for (i = 0U; i < n_tasks; i++) {
                if (!mux->lanes[i].done) {
                    mux->lanes[i].ctr.total_bytes_sent +=
                        (uint64_t)mux->lanes[i].tx_len;
                    mux->lanes[i].ctr.total_bytes_recv +=
                        (uint64_t)mux->lanes[i].rx_len;
                    if (i == primary) {
                        mux->lanes[i].ctr.sync_rtts += d_rtt;
                        mux->lanes[i].ctr.exchanges += d_exch;
                        mux->lanes[i].ctr.recv_after_send += d_ras;
                        mux->lanes[i].ctr.recv_calls += d_rc;
                        mux->lanes[i].ctr.send_calls += d_sc;
                        mux->lanes[i].vclock_ns += d_ns;
                    }
                    mux->lanes[i].io_rc = 0;
                }
            }
        }
    }

cleanup:
    if (attr_inited) {
        pthread_attr_destroy(&attr);
    }
    for (i = 0U; i < n_tasks; i++) {
        if (mux->lanes[i].thread_created && !mux->lanes[i].done) {
            if (mux->lanes[i].started) {
                while (!mux->lanes[i].done) {
                    mux->lanes[i].io_rc = -1;
                    mux_resume_lane(mux, i);
                }
            } else {
                mux_abort_unstarted_lane(mux, i);
            }
        }
    }
    for (i = 0U; i < n_tasks; i++) {
        if (mux->lanes[i].thread_created) {
            (void)pthread_join(mux->lanes[i].tid, NULL);
        }
    }
    if (net->mux == mux) {
        net->mux = NULL;
    }
    for (i = 0U; i < n_tasks; i++) {
        if (mux->lanes[i].cond_inited) {
            (void)pthread_cond_destroy(&mux->lanes[i].cv);
        }
    }
    if (mux->sched_cv_inited) {
        (void)pthread_cond_destroy(&mux->sched_cv);
    }
    if (mux->mu_inited) {
        (void)pthread_mutex_destroy(&mux->mu);
    }
    mux_zeroize(tx_buf, tx_cap);
    free(tx_buf);
    mux_zeroize(rx_buf, rx_cap);
    free(rx_buf);
    mux_zeroize(mux, sizeof(*mux));
    free(mux);
    return rc;
}

#ifdef TPC_TESTING
void tpc_test_net_set_mux_rush_hook(tpc_net_t *net,
                                    tpc_test_mux_rush_fn fn, void *ctx)
{
    if (net != NULL) {
        net->test_rush_fn = fn;
        net->test_rush_ctx = ctx;
    }
}
#endif
