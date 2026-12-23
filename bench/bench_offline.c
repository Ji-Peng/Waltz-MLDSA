/*
 * Full two-party offline preprocessing benchmark across ML-DSA-44,
 * ML-DSA-65, and ML-DSA-87 at s = 64 (groups of 3 / 2 / 2 attempts,
 * triple batch >= 2^20, bucket B = 4) and s = 40 (groups of 2 attempts,
 * bucket B = 3).
 *
 * Both parties run as separate OS processes over loopback TCP by default
 * so each party's peak RSS is measured independently via
 * getrusage(RUSAGE_SELF) (use -T or -S to run both parties as threads of
 * one process, in which case per-party RSS columns report the shared
 * process value). All communication byte counts are two-party totals per
 * attempt (decimal MB = 10^6 bytes).
 *
 * Usage: bench_offline [-l 44|65|87|all] [-s 40|64|both] [-n groups]
 *                      [-A attempts] [-b log2 batch]
 *                      [-p none|lan|wan50|mobile] [-t threads]
 *                      [--seed N] [--role 0|1 --listen [host:]port |
 *                       --connect host:port] [-c csv_file] [-T] [-S]
 *   -t  per-party thread count (default 1; backend is single-threaded)
 *   -T  run both parties as threads in one process (shared peak RSS)
 *   -S  use the dealer stand-in for circuit outputs (threaded, test only)
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "offline_pair.h"

#define COT_MODEL_BITS 0.2
#define TRIPLE_MODEL_S64 137.2
#define TRIPLE_MODEL_S40 74.8

typedef struct {
    tpc_level_t level;
    const char *name;
    unsigned sec;
    size_t A;
    size_t groups;
    int bucket;
    unsigned threads;
    int role;
    double triples_b;
    double gmw_b;
    double flags_b;
    double tables_b;
    double commits_b;
    double coins_b;
    double total_b;
    double priced_b;
    double spec_mb;
    double c_meas_bits;
    double t_meas_bits;
    double triples_ms;
    double gmw_ms;
    double tables_ms;
    double commits_ms;
    double coins_ms;
    double wall_ms;
    double p0_cpu_ms;
    double p1_cpu_ms;
    uint64_t setup_bytes;
    double setup_ms;
    uint64_t keygen_bytes;
    double keygen_ms;
    uint64_t peak_rss_kb;
    size_t storage_bytes_per_att_party;
    uint64_t p0_peak_rss_kb;
    uint64_t p1_peak_rss_kb;
    int rss_per_party;
} bench_res_t;

typedef struct {
    int rc;
    tpc_off_meter_t m_setup[TPC_OFF_NCAT];
    tpc_off_meter_t m_prep[TPC_OFF_NCAT];
    uint64_t prep_ns;
    uint64_t prep_cpu_ns;
    uint64_t peak_rss_kb;
    unsigned os_threads;
} off_child_res_t;

typedef struct {
    int role;
    int lfd;
    tpc_net_t sync_net;
    char host[256];
    uint16_t port;
    int is_listener;
} remote_ctx_t;

static int write_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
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

static int read_all_fd(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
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

static int sync_barrier(tpc_net_t *sync_net)
{
    uint8_t tx = 0xA5U;
    uint8_t rx = 0U;
    if (tpc_net_exchange(sync_net, &tx, 1U, &rx, 1U) != 0) {
        return -1;
    }
    return (rx == 0xA5U) ? 0 : -1;
}

static uint64_t get_peak_rss_kb(void)
{
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return 0ULL;
    }
    return (ru.ru_maxrss > 0) ? (uint64_t)ru.ru_maxrss : 0ULL;
}

static uint64_t get_cpu_time_ns(void)
{
    struct rusage ru;
    uint64_t u;
    uint64_t s;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return 0ULL;
    }
    u = (uint64_t)ru.ru_utime.tv_sec * 1000000000ULL +
        (uint64_t)ru.ru_utime.tv_usec * 1000ULL;
    s = (uint64_t)ru.ru_stime.tv_sec * 1000000000ULL +
        (uint64_t)ru.ru_stime.tv_usec * 1000ULL;
    return u + s;
}

static unsigned get_os_thread_count(void)
{
    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    unsigned cnt = 0U;
    if (fp == NULL) {
        return 0U;
    }
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strncmp(line, "Threads:", 8U) == 0) {
            cnt = (unsigned)strtoul(line + 8, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return cnt;
}

static void put_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t get_le32(const uint8_t in[4])
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

static void put_le64(uint8_t out[8], uint64_t v)
{
    unsigned int i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

static uint64_t get_le64(const uint8_t in[8])
{
    uint64_t v = 0ULL;
    unsigned int i;
    for (i = 0U; i < 8U; i++) {
        v |= ((uint64_t)in[i]) << (8U * i);
    }
    return v;
}

static int parse_port_u16(const char *s, uint16_t *port_out)
{
    char *end = NULL;
    unsigned long v;
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+') {
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v == 0UL ||
        v > 65535UL) {
        return -1;
    }
    *port_out = (uint16_t)v;
    return 0;
}

static int parse_host_port(const char *spec, int allow_empty_host,
                           char *host_out, size_t host_cap,
                           uint16_t *port_out)
{
    const char *colon;
    if (spec == NULL || spec[0] == '\0' || host_out == NULL ||
        host_cap == 0U || port_out == NULL) {
        return -1;
    }
    if (spec[0] == '[') {
        const char *rb = strchr(spec + 1, ']');
        size_t hlen;
        if (rb == NULL || rb[1] != ':') {
            return -1;
        }
        hlen = (size_t)(rb - (spec + 1));
        if (hlen == 0U || hlen >= host_cap) {
            return -1;
        }
        memcpy(host_out, spec + 1, hlen);
        host_out[hlen] = '\0';
        return parse_port_u16(rb + 2, port_out);
    }
    colon = strrchr(spec, ':');
    if (colon == NULL) {
        if (!allow_empty_host) {
            return -1;
        }
        host_out[0] = '\0';
        return parse_port_u16(spec, port_out);
    }
    {
        size_t hlen = (size_t)(colon - spec);
        if (hlen == 0U && !allow_empty_host) {
            return -1;
        }
        if (hlen >= host_cap) {
            return -1;
        }
        memcpy(host_out, spec, hlen);
        host_out[hlen] = '\0';
    }
    return parse_port_u16(colon + 1, port_out);
}

#define OFF_HELLO_BYTES 64U
#define OFF_HELLO_VER 1U

static int exchange_off_hello(tpc_net_t *sync_net, int role,
                              uint32_t levels_mask, uint32_t secs_mask,
                              size_t groups, size_t A_opt, int logb,
                              uint64_t seed, const char *profile)
{
    uint8_t tx[OFF_HELLO_BYTES];
    uint8_t rx[OFF_HELLO_BYTES];
    size_t plen;
    uint32_t p_ver;
    uint8_t p_role;
    uint32_t p_lmask;
    uint32_t p_smask;
    uint32_t p_groups;
    uint32_t p_A;
    uint32_t p_logb;
    uint64_t p_seed;
    char p_prof[17];

    memset(tx, 0, sizeof(tx));
    tx[0] = 'T';
    tx[1] = 'P';
    tx[2] = 'C';
    tx[3] = 'O';
    put_le32(tx + 4, OFF_HELLO_VER);
    tx[8] = (uint8_t)role;
    put_le32(tx + 12, levels_mask);
    put_le32(tx + 16, secs_mask);
    put_le32(tx + 20, (uint32_t)groups);
    put_le32(tx + 24, (uint32_t)A_opt);
    put_le32(tx + 28, (uint32_t)logb);
    put_le64(tx + 32, seed);
    plen = strlen(profile);
    if (plen > 15U) {
        plen = 15U;
    }
    memcpy(tx + 40, profile, plen);

    if (tpc_net_exchange(sync_net, tx, sizeof(tx), rx, sizeof(rx)) != 0) {
        fprintf(stderr,
                "bench_offline: parameter hello exchange failed\n");
        return -1;
    }
    if (memcmp(rx, "TPCO", 4U) != 0) {
        fprintf(stderr, "bench_offline: invalid peer hello magic\n");
        return -1;
    }
    p_ver = get_le32(rx + 4);
    p_role = rx[8];
    p_lmask = get_le32(rx + 12);
    p_smask = get_le32(rx + 16);
    p_groups = get_le32(rx + 20);
    p_A = get_le32(rx + 24);
    p_logb = get_le32(rx + 28);
    p_seed = get_le64(rx + 32);
    memcpy(p_prof, rx + 40, 16U);
    p_prof[16] = '\0';

    if (p_ver != OFF_HELLO_VER) {
        fprintf(stderr,
                "bench_offline: hello version mismatch (%u vs %u)\n",
                (unsigned)OFF_HELLO_VER, (unsigned)p_ver);
        return -1;
    }
    if (p_role != (uint8_t)(1 - role)) {
        fprintf(stderr,
                "bench_offline: role mismatch (local=%d, peer=%u; roles "
                "must be 0 and 1)\n",
                role, (unsigned)p_role);
        return -1;
    }
    if (p_lmask != levels_mask || p_smask != secs_mask ||
        p_groups != (uint32_t)groups || p_A != (uint32_t)A_opt ||
        p_logb != (uint32_t)logb || p_seed != seed ||
        strcmp(p_prof, profile) != 0) {
        fprintf(stderr,
                "bench_offline: parameter mismatch between parties:\n"
                "  local: levels=0x%x secs=0x%x groups=%zu A=%zu logb=%d "
                "seed=%llu profile=%s\n"
                "  peer:  levels=0x%x secs=0x%x groups=%u A=%u logb=%u "
                "seed=%llu profile=%s\n",
                (unsigned)levels_mask, (unsigned)secs_mask, groups, A_opt,
                logb, (unsigned long long)seed, profile, (unsigned)p_lmask,
                (unsigned)p_smask, (unsigned)p_groups, (unsigned)p_A,
                (unsigned)p_logb, (unsigned long long)p_seed, p_prof);
        return -1;
    }
    return 0;
}

static int parse_positive_uint(const char *s, unsigned *out)
{
    char *end = NULL;
    unsigned long v;
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+') {
        return -1;
    }
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v == 0UL || v > 1024UL) {
        return -1;
    }
    *out = (unsigned)v;
    return 0;
}

static double spec_mb_for(tpc_level_t lv, unsigned sec)
{
    if (sec >= 64U) {
        switch (lv) {
            case TPC_LEVEL_44:
                return 9.88;
            case TPC_LEVEL_65:
                return 14.29;
            case TPC_LEVEL_87:
                return 16.61;
            default:
                return 0.0;
        }
    }
    switch (lv) {
        case TPC_LEVEL_44:
            return 5.71;
        case TPC_LEVEL_65:
            return 8.51;
        case TPC_LEVEL_87:
            return 9.64;
        default:
            return 0.0;
    }
}

static size_t default_group_for(const tpc_params_t *p, unsigned sec)
{
    if (sec >= 64U) {
        return tpc_off_default_group(p);
    }
    return 2U;
}

static double cat_bytes(const tpc_off_meter_t m0[TPC_OFF_NCAT],
                        const tpc_off_meter_t m1[TPC_OFF_NCAT],
                        tpc_off_cat_t c)
{
    return (double)(m0[c].sent + m1[c].sent);
}

static double cat_ms(const tpc_off_meter_t m0[TPC_OFF_NCAT],
                     const tpc_off_meter_t m1[TPC_OFF_NCAT],
                     tpc_off_cat_t c)
{
    uint64_t ns = m0[c].ns > m1[c].ns ? m0[c].ns : m1[c].ns;
    return (double)ns / 1e6;
}

static double cat_bytes_single(const tpc_off_meter_t m[TPC_OFF_NCAT],
                               tpc_off_cat_t c)
{
    return (double)(m[c].sent + m[c].recv);
}

static double cat_ms_single(const tpc_off_meter_t m[TPC_OFF_NCAT],
                            tpc_off_cat_t c)
{
    return (double)m[c].ns / 1e6;
}

static int run_party_connected(const tpc_params_t *p, uint8_t id,
                               const tpc_off_opts_t *opts,
                               const char *profile, unsigned req_threads,
                               size_t groups, size_t A, tpc_net_t *off_net,
                               tpc_net_t *sync_net, off_child_res_t *cres)
{
    tpc_party_t *P = NULL;
    tpc_off_t *o = NULL;
    uint64_t cpu0 = 0ULL;
    uint64_t cpu1 = 0ULL;
    size_t gi;
    int rc = -1;

    memset(cres, 0, sizeof(*cres));
    cres->rc = -1;

    if (tpc_net_set_profile_name(off_net, profile) != 0 ||
        tpc_net_set_profile_name(sync_net, "none") != 0) {
        goto done;
    }

    P = tpc_party_new(p, id);
    if (P == NULL) {
        goto done;
    }
    if (sync_barrier(sync_net) != 0) {
        goto done;
    }
    o = tpc_off_new(p, id, off_net, opts);
    if (o == NULL) {
        goto done;
    }
    if (sync_barrier(sync_net) != 0) {
        goto done;
    }
    if (tpc_off_keygen(o, P) != 0) {
        goto done;
    }
    tpc_off_get_meters(o, cres->m_setup);
    tpc_off_reset_meters(o);

    cpu0 = get_cpu_time_ns();
    for (gi = 0U; gi < groups; gi++) {
        uint32_t atts[64];
        uint64_t t0;
        if (sync_barrier(sync_net) != 0) {
            goto done;
        }
        t0 = tpc_net_now_ns();
        if (tpc_off_prepare_group(o, P, A, atts) != 0) {
            goto done;
        }
        cres->prep_ns += tpc_net_now_ns() - t0;
    }
    cpu1 = get_cpu_time_ns();
    cres->prep_cpu_ns = (cpu1 >= cpu0) ? (cpu1 - cpu0) : 0ULL;
    cres->os_threads = get_os_thread_count();
    if (req_threads == 1U && cres->os_threads > 1U) {
        fprintf(
            stderr,
            "bench_offline: warning: party %u requested 1 thread but "
            "observed %u OS threads (runtime or emulator helper threads; "
            "the count is recorded)\n",
            (unsigned)id, cres->os_threads);
    }

    tpc_off_get_meters(o, cres->m_prep);
    cres->peak_rss_kb = get_peak_rss_kb();
    cres->rc = 0;
    rc = 0;

done:
    tpc_off_free(o);
    tpc_party_free(P);
    return rc;
}

static int run_child_party(const tpc_params_t *p, uint8_t id,
                           const tpc_off_opts_t *opts, const char *profile,
                           unsigned req_threads, size_t groups, size_t A,
                           int off_lfd, int sync_lfd, uint16_t off_port,
                           uint16_t sync_port, off_child_res_t *cres)
{
    tpc_net_t off_net;
    tpc_net_t sync_net;
    int rc = -1;

    memset(&off_net, 0, sizeof(off_net));
    memset(&sync_net, 0, sizeof(sync_net));
    off_net.rx_fd = off_net.tx_fd = -1;
    sync_net.rx_fd = sync_net.tx_fd = -1;

    if (id == 0U) {
        if (tpc_net_tcp_accept(&off_net, off_lfd, 0U) != 0 ||
            tpc_net_tcp_accept(&sync_net, sync_lfd, 0U) != 0) {
            goto done;
        }
    } else {
        if (tpc_net_tcp_connect(&off_net, "127.0.0.1", off_port, 1U,
                                10000U) != 0 ||
            tpc_net_tcp_connect(&sync_net, "127.0.0.1", sync_port, 1U,
                                10000U) != 0) {
            goto done;
        }
    }
    /* Oversubscribed scaling runs can starve one party for longer than the
     * library's default receive timeout, so the benchmark allows 120 s. */
    (void)tpc_net_set_recv_timeout(&off_net, 120000U);
    (void)tpc_net_set_recv_timeout(&sync_net, 120000U);
    rc = run_party_connected(p, id, opts, profile, req_threads, groups, A,
                             &off_net, &sync_net, cres);

done:
    if (rc != 0) {
        int err = errno;
        fprintf(stderr, "party %u: offline run failed (errno %d: %s)\n",
                (unsigned)id, err, strerror(err));
    }
    tpc_net_close(&off_net);
    tpc_net_close(&sync_net);
    return rc;
}

static int run_pair_procs(const tpc_params_t *p,
                          const tpc_off_opts_t *opts, const char *profile,
                          unsigned req_threads, size_t groups, size_t A,
                          off_child_res_t cres[2])
{
    int off_lfd = -1;
    int sync_lfd = -1;
    uint16_t off_port = 0U;
    uint16_t sync_port = 0U;
    int pfd[2][2];
    pid_t pids[2];
    int i;
    int ok = 1;

    pids[0] = pids[1] = -1;
    if (tpc_net_tcp_listen("127.0.0.1", 0U, &off_lfd, &off_port) != 0 ||
        tpc_net_tcp_listen("127.0.0.1", 0U, &sync_lfd, &sync_port) != 0) {
        goto fail_fds;
    }
    if (pipe(pfd[0]) != 0) {
        goto fail_fds;
    }
    if (pipe(pfd[1]) != 0) {
        close(pfd[0][0]);
        close(pfd[0][1]);
        goto fail_fds;
    }

    fflush(stdout);
    fflush(stderr);

    for (i = 0; i < 2; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            ok = 0;
            break;
        }
        if (pid == 0) {
            off_child_res_t r;
            int crc;
            close(pfd[0][0]);
            close(pfd[1][0]);
            close(pfd[1 - i][1]);
            if (i == 1) {
                close(off_lfd);
                close(sync_lfd);
                off_lfd = sync_lfd = -1;
            }
            crc = run_child_party(p, (uint8_t)i, opts, profile,
                                  req_threads, groups, A, off_lfd,
                                  sync_lfd, off_port, sync_port, &r);
            if (i == 0) {
                close(off_lfd);
                close(sync_lfd);
            }
            (void)write_all_fd(pfd[i][1], &r, sizeof(r));
            close(pfd[i][1]);
            _exit(crc == 0 ? 0 : 1);
        }
        pids[i] = pid;
    }

    close(off_lfd);
    close(sync_lfd);
    close(pfd[0][1]);
    close(pfd[1][1]);

    for (i = 0; i < 2; i++) {
        if (ok) {
            if (read_all_fd(pfd[i][0], &cres[i], sizeof(cres[i])) != 0 ||
                cres[i].rc != 0) {
                ok = 0;
            }
        }
        close(pfd[i][0]);
    }
    for (i = 0; i < 2; i++) {
        int st = 0;
        if (pids[i] > 0) {
            (void)waitpid(pids[i], &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                ok = 0;
            }
        }
    }
    return (ok && cres[0].rc == 0 && cres[1].rc == 0) ? 0 : -1;

fail_fds:
    if (off_lfd >= 0) {
        close(off_lfd);
    }
    if (sync_lfd >= 0) {
        close(sync_lfd);
    }
    return -1;
}

static int run_remote_one(remote_ctx_t *rctx, const tpc_params_t *p,
                          const tpc_off_opts_t *opts, const char *profile,
                          unsigned req_threads, size_t groups, size_t A,
                          off_child_res_t *cres)
{
    tpc_net_t off_net;
    int rc = -1;

    memset(&off_net, 0, sizeof(off_net));
    off_net.rx_fd = off_net.tx_fd = -1;

    if (rctx->is_listener) {
        if (tpc_net_tcp_accept(&off_net, rctx->lfd, (uint8_t)rctx->role) !=
            0) {
            fprintf(stderr,
                    "bench_offline: failed to accept offline channel\n");
            goto done;
        }
    } else {
        if (tpc_net_tcp_connect(&off_net, rctx->host, rctx->port,
                                (uint8_t)rctx->role, 30000U) != 0) {
            fprintf(stderr,
                    "bench_offline: failed to connect offline channel\n");
            goto done;
        }
    }
    (void)tpc_net_set_recv_timeout(&off_net, 120000U);
    if (sync_barrier(&rctx->sync_net) != 0) {
        goto done;
    }

    rc = run_party_connected(p, (uint8_t)rctx->role, opts, profile,
                             req_threads, groups, A, &off_net,
                             &rctx->sync_net, cres);

done:
    tpc_net_close(&off_net);
    return rc;
}

static int run_one(tpc_level_t lv, unsigned sec, size_t groups,
                   size_t A_opt, int logb, const char *profile,
                   unsigned req_threads, int use_standin, int use_threads,
                   remote_ctx_t *rctx, bench_res_t *out)
{
    static pairing_t pr;
    const tpc_params_t *p = tpc_params_get(lv);
    tpc_off_opts_t opts;
    tpc_off_meter_t m_setup[2][TPC_OFF_NCAT];
    tpc_off_meter_t m[2][TPC_OFF_NCAT];
    off_child_res_t remote_res;
    int single_role = (rctx != NULL);
    size_t A;
    size_t gi;
    uint64_t wall = 0U;
    uint64_t p0_cpu_ns = 0ULL;
    uint64_t p1_cpu_ns = 0ULL;
    uint64_t p0_rss = 0ULL;
    uint64_t p1_rss = 0ULL;
    uint64_t tot_rss = 0ULL;
    int rss_per_party = 0;
    double att;
    double cot_bytes = 0.0;
    double cot_cnt = 0.0;
    double c_meas;
    double t_meas;
    double triple_model =
        (sec >= 64U) ? TRIPLE_MODEL_S64 : TRIPLE_MODEL_S40;
    int rc[2];
    int i;

    if (p == NULL) {
        return -1;
    }
    A = (A_opt != 0U) ? A_opt : default_group_for(p, sec);
    if (A == 0U || A > 64U) {
        return -1;
    }

    memset(&opts, 0, sizeof(opts));
    opts.sec = sec;
    if (logb > 0) {
        opts.triple_batch = (size_t)1 << logb;
    }

    if (single_role) {
        if (run_remote_one(rctx, p, &opts, profile, req_threads, groups, A,
                           &remote_res) != 0) {
            fprintf(stderr, "%s (s=%u): single-role offline run failed\n",
                    p->name, sec);
            return -1;
        }
        wall = remote_res.prep_ns;
        if (rctx->role == 0) {
            p0_cpu_ns = remote_res.prep_cpu_ns;
            p0_rss = remote_res.peak_rss_kb;
        } else {
            p1_cpu_ns = remote_res.prep_cpu_ns;
            p1_rss = remote_res.peak_rss_kb;
        }
        tot_rss = remote_res.peak_rss_kb;
        rss_per_party = 1;
    } else if (!use_standin && !use_threads) {
        off_child_res_t cres[2];
        if (run_pair_procs(p, &opts, profile, req_threads, groups, A,
                           cres) != 0) {
            fprintf(stderr, "%s (s=%u): two-process offline run failed\n",
                    p->name, sec);
            return -1;
        }
        memcpy(m_setup[0], cres[0].m_setup, sizeof(m_setup[0]));
        memcpy(m_setup[1], cres[1].m_setup, sizeof(m_setup[1]));
        memcpy(m[0], cres[0].m_prep, sizeof(m[0]));
        memcpy(m[1], cres[1].m_prep, sizeof(m[1]));
        wall = cres[0].prep_ns > cres[1].prep_ns ? cres[0].prep_ns
                                                 : cres[1].prep_ns;
        p0_cpu_ns = cres[0].prep_cpu_ns;
        p1_cpu_ns = cres[1].prep_cpu_ns;
        p0_rss = cres[0].peak_rss_kb;
        p1_rss = cres[1].peak_rss_kb;
        tot_rss = p0_rss + p1_rss;
        rss_per_party = 1;
    } else {
        uint64_t cpu0;
        uint64_t cpu1;
        /* Threaded or stand-in mode: both parties run as threads of this
         * process, so getrusage(RUSAGE_SELF) reports the combined process
         * high-water mark and CPU time for both per-party columns. */
        if (use_standin) {
            if (pairing_open(&pr, lv, &opts, 3U) != 0) {
                fprintf(stderr,
                        "%s (s=%u): stand-in pairing setup failed\n",
                        p->name, sec);
                return -1;
            }
        } else {
            if (pairing_open_real(&pr, lv, &opts) != 0) {
                fprintf(stderr,
                        "%s (s=%u): pairing setup + keygen failed\n",
                        p->name, sec);
                return -1;
            }
        }

        tpc_off_get_meters(pr.o[0], m_setup[0]);
        tpc_off_get_meters(pr.o[1], m_setup[1]);
        tpc_off_reset_meters(pr.o[0]);
        tpc_off_reset_meters(pr.o[1]);
        cpu0 = get_cpu_time_ns();
        for (gi = 0U; gi < groups; gi++) {
            uint32_t atts[64];
            int hrc;
            if (use_standin) {
                hrc = pairing_prepare(&pr, A, atts, NULL, rc);
            } else {
                hrc = pairing_prepare_real(&pr, A, atts, rc);
            }
            if (hrc != 0 || rc[0] != 0 || rc[1] != 0) {
                fprintf(stderr,
                        "%s (s=%u): preparation failed (rc %d, %d)\n",
                        p->name, sec, rc[0], rc[1]);
                pairing_close(&pr);
                return -1;
            }
            wall += pr.ns[0] > pr.ns[1] ? pr.ns[0] : pr.ns[1];
        }
        cpu1 = get_cpu_time_ns();
        p0_cpu_ns = (cpu1 >= cpu0) ? (cpu1 - cpu0) : 0ULL;
        p1_cpu_ns = p0_cpu_ns;
        tpc_off_get_meters(pr.o[0], m[0]);
        tpc_off_get_meters(pr.o[1], m[1]);
        tot_rss = get_peak_rss_kb();
        p0_rss = tot_rss;
        p1_rss = tot_rss;
        rss_per_party = 0;
        pairing_close(&pr);
    }

    att = (double)(groups * A);
    memset(out, 0, sizeof(*out));
    out->role = single_role ? rctx->role : -1;
    out->threads = 1U;
    out->level = lv;
    out->name = p->name;
    out->sec = sec;
    out->A = A;
    out->groups = groups;
    out->peak_rss_kb = tot_rss;
    out->storage_bytes_per_att_party = tpc_attempt_storage_bytes(p);
    out->p0_peak_rss_kb = p0_rss;
    out->p1_peak_rss_kb = p1_rss;
    out->rss_per_party = rss_per_party;

    if (single_role) {
        const tpc_off_meter_t *ms = remote_res.m_setup;
        const tpc_off_meter_t *mp = remote_res.m_prep;
        uint64_t sb = ms[TPC_OFF_SETUP].sent + ms[TPC_OFF_SETUP].recv;
        uint64_t kb = 0ULL;
        double kms = 0.0;
        double priced = 0.0;

        for (i = 0; i < TPC_OFF_NCAT; i++) {
            if (i == TPC_OFF_SETUP) {
                continue;
            }
            kb += ms[i].sent + ms[i].recv;
            kms += cat_ms_single(ms, (tpc_off_cat_t)i);
        }
        for (i = 0; i < TPC_OFF_NCAT; i++) {
            if (i == TPC_OFF_SETUP || i == TPC_OFF_KEY) {
                continue;
            }
            cot_bytes += (double)(mp[i].cot_sent + mp[i].cot_recv);
            cot_cnt += (double)mp[i].cots;
        }
        c_meas = cot_cnt > 0.0 ? cot_bytes / cot_cnt : 0.0;
        {
            const tpc_off_meter_t *a = &mp[TPC_OFF_TRIPLES];
            double own = (double)((a->sent - a->cot_sent) +
                                  (a->recv - a->cot_recv));
            t_meas = a->ands > 0U ? (own + (double)a->cots * c_meas) /
                                        (double)a->ands
                                  : 0.0;
        }
        out->setup_bytes = sb;
        out->setup_ms = cat_ms_single(ms, TPC_OFF_SETUP);
        out->keygen_bytes = kb;
        out->keygen_ms = kms;
        out->bucket =
            (mp[TPC_OFF_TRIPLES].ands > 0U)
                ? tpc_tinyot_bucket_size(
                      sec, (size_t)(mp[TPC_OFF_TRIPLES].ands / groups))
                : 0;
        out->triples_b = cat_bytes_single(mp, TPC_OFF_TRIPLES) / att;
        out->flags_b = cat_bytes_single(mp, TPC_OFF_FLAGS) / att;
        out->gmw_b = (cat_bytes_single(mp, TPC_OFF_GMW) +
                      cat_bytes_single(mp, TPC_OFF_FLAGS)) /
                     att;
        out->tables_b = (cat_bytes_single(mp, TPC_OFF_ONEHOT) +
                         cat_bytes_single(mp, TPC_OFF_ROW_COT) +
                         cat_bytes_single(mp, TPC_OFF_ROW_PROD) +
                         cat_bytes_single(mp, TPC_OFF_ROW_CHECK) +
                         cat_bytes_single(mp, TPC_OFF_EQ) +
                         cat_bytes_single(mp, TPC_OFF_ROW_OPEN)) /
                        att;
        out->commits_b = (cat_bytes_single(mp, TPC_OFF_MASK_INPUT) +
                          cat_bytes_single(mp, TPC_OFF_COMMIT) +
                          cat_bytes_single(mp, TPC_OFF_LINK_MASK) +
                          cat_bytes_single(mp, TPC_OFF_LINK_OPEN) +
                          cat_bytes_single(mp, TPC_OFF_LINK_PROOF)) /
                         att;
        out->coins_b = cat_bytes_single(mp, TPC_OFF_COIN) / att;
        out->total_b = out->triples_b + out->gmw_b + out->tables_b +
                       out->commits_b + out->coins_b;
        for (i = 0; i < TPC_OFF_NCAT; i++) {
            const tpc_off_meter_t *a = &mp[i];
            if (i == TPC_OFF_SETUP || i == TPC_OFF_KEY) {
                continue;
            }
            if (i == TPC_OFF_TRIPLES) {
                priced += (double)a->ands * triple_model / 8.0;
            } else {
                double own = (double)((a->sent - a->cot_sent) +
                                      (a->recv - a->cot_recv));
                priced += own + (double)a->cots * COT_MODEL_BITS / 8.0;
            }
        }
        out->priced_b = priced / att;
        out->triples_ms = cat_ms_single(mp, TPC_OFF_TRIPLES) / att;
        out->gmw_ms = (cat_ms_single(mp, TPC_OFF_GMW) +
                       cat_ms_single(mp, TPC_OFF_FLAGS)) /
                      att;
        out->tables_ms = (cat_ms_single(mp, TPC_OFF_ONEHOT) +
                          cat_ms_single(mp, TPC_OFF_ROW_COT) +
                          cat_ms_single(mp, TPC_OFF_ROW_PROD) +
                          cat_ms_single(mp, TPC_OFF_ROW_CHECK) +
                          cat_ms_single(mp, TPC_OFF_EQ) +
                          cat_ms_single(mp, TPC_OFF_ROW_OPEN)) /
                         att;
        out->commits_ms = (cat_ms_single(mp, TPC_OFF_MASK_INPUT) +
                           cat_ms_single(mp, TPC_OFF_COMMIT) +
                           cat_ms_single(mp, TPC_OFF_LINK_MASK) +
                           cat_ms_single(mp, TPC_OFF_LINK_OPEN) +
                           cat_ms_single(mp, TPC_OFF_LINK_PROOF)) /
                          att;
        out->coins_ms = cat_ms_single(mp, TPC_OFF_COIN) / att;
    } else {
        uint64_t sb = m_setup[0][TPC_OFF_SETUP].sent +
                      m_setup[1][TPC_OFF_SETUP].sent;
        uint64_t kb = 0ULL;
        double kms = 0.0;
        double priced = 0.0;

        for (i = 0; i < TPC_OFF_NCAT; i++) {
            if (i == TPC_OFF_SETUP) {
                continue;
            }
            kb += m_setup[0][i].sent + m_setup[1][i].sent;
            kms += cat_ms(m_setup[0], m_setup[1], (tpc_off_cat_t)i);
        }

        for (i = 0; i < TPC_OFF_NCAT; i++) {
            if (i == TPC_OFF_SETUP || i == TPC_OFF_KEY) {
                continue;
            }
            cot_bytes += (double)(m[0][i].cot_sent + m[1][i].cot_sent);
            cot_cnt += (double)m[0][i].cots;
        }
        c_meas = cot_cnt > 0.0 ? cot_bytes / cot_cnt : 0.0;
        {
            const tpc_off_meter_t *a = &m[0][TPC_OFF_TRIPLES];
            const tpc_off_meter_t *b = &m[1][TPC_OFF_TRIPLES];
            double own =
                (double)(a->sent - a->cot_sent + b->sent - b->cot_sent);
            t_meas = a->ands > 0U ? (own + (double)a->cots * c_meas) /
                                        (double)a->ands
                                  : 0.0;
        }

        out->setup_bytes = sb;
        out->setup_ms = cat_ms(m_setup[0], m_setup[1], TPC_OFF_SETUP);
        out->keygen_bytes = kb;
        out->keygen_ms = kms;
        out->bucket =
            (m[0][TPC_OFF_TRIPLES].ands > 0U)
                ? tpc_tinyot_bucket_size(
                      sec, (size_t)(m[0][TPC_OFF_TRIPLES].ands / groups))
                : 0;
        out->triples_b = cat_bytes(m[0], m[1], TPC_OFF_TRIPLES) / att;
        out->flags_b = cat_bytes(m[0], m[1], TPC_OFF_FLAGS) / att;
        out->gmw_b = (cat_bytes(m[0], m[1], TPC_OFF_GMW) +
                      cat_bytes(m[0], m[1], TPC_OFF_FLAGS)) /
                     att;
        out->tables_b = (cat_bytes(m[0], m[1], TPC_OFF_ONEHOT) +
                         cat_bytes(m[0], m[1], TPC_OFF_ROW_COT) +
                         cat_bytes(m[0], m[1], TPC_OFF_ROW_PROD) +
                         cat_bytes(m[0], m[1], TPC_OFF_ROW_CHECK) +
                         cat_bytes(m[0], m[1], TPC_OFF_EQ) +
                         cat_bytes(m[0], m[1], TPC_OFF_ROW_OPEN)) /
                        att;
        out->commits_b = (cat_bytes(m[0], m[1], TPC_OFF_MASK_INPUT) +
                          cat_bytes(m[0], m[1], TPC_OFF_COMMIT) +
                          cat_bytes(m[0], m[1], TPC_OFF_LINK_MASK) +
                          cat_bytes(m[0], m[1], TPC_OFF_LINK_OPEN) +
                          cat_bytes(m[0], m[1], TPC_OFF_LINK_PROOF)) /
                         att;
        out->coins_b = cat_bytes(m[0], m[1], TPC_OFF_COIN) / att;
        out->total_b = out->triples_b + out->gmw_b + out->tables_b +
                       out->commits_b + out->coins_b;

        /* Model-priced total: re-price measured COTs and AND triples at
         * the model's unit costs (0.2 bits/COT; 137.2 or 74.8
         * bits/triple). */
        for (i = 0; i < TPC_OFF_NCAT; i++) {
            const tpc_off_meter_t *a = &m[0][i];
            const tpc_off_meter_t *b = &m[1][i];
            if (i == TPC_OFF_SETUP || i == TPC_OFF_KEY) {
                continue;
            }
            if (i == TPC_OFF_TRIPLES) {
                priced += (double)a->ands * triple_model / 8.0;
            } else {
                double own = (double)(a->sent - a->cot_sent + b->sent -
                                      b->cot_sent);
                priced += own + (double)a->cots * COT_MODEL_BITS / 8.0;
            }
        }
        out->priced_b = priced / att;
        out->triples_ms = cat_ms(m[0], m[1], TPC_OFF_TRIPLES) / att;
        out->gmw_ms = (cat_ms(m[0], m[1], TPC_OFF_GMW) +
                       cat_ms(m[0], m[1], TPC_OFF_FLAGS)) /
                      att;
        out->tables_ms = (cat_ms(m[0], m[1], TPC_OFF_ONEHOT) +
                          cat_ms(m[0], m[1], TPC_OFF_ROW_COT) +
                          cat_ms(m[0], m[1], TPC_OFF_ROW_PROD) +
                          cat_ms(m[0], m[1], TPC_OFF_ROW_CHECK) +
                          cat_ms(m[0], m[1], TPC_OFF_EQ) +
                          cat_ms(m[0], m[1], TPC_OFF_ROW_OPEN)) /
                         att;
        out->commits_ms = (cat_ms(m[0], m[1], TPC_OFF_MASK_INPUT) +
                           cat_ms(m[0], m[1], TPC_OFF_COMMIT) +
                           cat_ms(m[0], m[1], TPC_OFF_LINK_MASK) +
                           cat_ms(m[0], m[1], TPC_OFF_LINK_OPEN) +
                           cat_ms(m[0], m[1], TPC_OFF_LINK_PROOF)) /
                          att;
        out->coins_ms = cat_ms(m[0], m[1], TPC_OFF_COIN) / att;
    }

    out->spec_mb = spec_mb_for(lv, sec);
    out->c_meas_bits = c_meas * 8.0;
    out->t_meas_bits = t_meas * 8.0;
    out->wall_ms = (double)wall / 1e6 / att;
    out->p0_cpu_ms = (double)p0_cpu_ns / 1e6 / att;
    out->p1_cpu_ms = (double)p1_cpu_ns / 1e6 / att;

    if (single_role) {
        printf(
            "\n=== %s | s = %u (B = %d) | %zu group(s) of %zu attempt(s) "
            "| role=%d | profile=%s | threads=%u ===\n",
            out->name, out->sec, out->bucket, out->groups, out->A,
            out->role, profile, out->threads);
    } else {
        printf(
            "\n=== %s | s = %u (B = %d) | %zu group(s) of %zu attempt(s) "
            "| %s | threads=%u ===\n",
            out->name, out->sec, out->bucket, out->groups, out->A,
            use_standin ? "stand-in" : "real circuits + C_kg",
            out->threads);
    }
    printf(
        "  measured unit costs: COT %.3f bits (model %.1f), "
        "AND triple %.1f bits (model %.1f)\n",
        out->c_meas_bits, COT_MODEL_BITS, out->t_meas_bits, triple_model);
    printf("  %-14s %12s %8s %10s\n", "phase", "bytes/att", "MB/att",
           "ms/att");
    printf("  %-14s %12.0f %8.3f %10.1f\n", "triples", out->triples_b,
           out->triples_b / 1e6, out->triples_ms);
    printf("  %-14s %12.0f %8.3f %10.1f  (flags %.0f B)\n", "GMW+flags",
           out->gmw_b, out->gmw_b / 1e6, out->gmw_ms, out->flags_b);
    printf("  %-14s %12.0f %8.3f %10.1f\n", "table gates", out->tables_b,
           out->tables_b / 1e6, out->tables_ms);
    printf("  %-14s %12.0f %8.3f %10.1f\n", "commit+link", out->commits_b,
           out->commits_b / 1e6, out->commits_ms);
    printf("  %-14s %12.0f %8.3f %10.1f\n", "coins", out->coins_b,
           out->coins_b / 1e6, out->coins_ms);
    printf("  %-14s %12.0f %8.3f %10.1f\n", "total", out->total_b,
           out->total_b / 1e6, out->wall_ms);
    printf(
        "  wall: %.1f ms/att | CPU (user+sys): P0=%.1f ms/att, "
        "P1=%.1f ms/att%s\n",
        out->wall_ms, out->p0_cpu_ms, out->p1_cpu_ms,
        out->rss_per_party ? "" : " (shared process)");
    printf(
        "  model-priced: %.3f MB | spec: %.2f MB | "
        "meas/spec: %.3f | priced/spec: %.3f\n",
        out->priced_b / 1e6, out->spec_mb,
        (out->total_b / 1e6) / out->spec_mb,
        (out->priced_b / 1e6) / out->spec_mb);
    printf(
        "  one-time setup: %llu B (%.1f ms) | keygen: %llu B (%.1f ms)\n",
        (unsigned long long)out->setup_bytes, out->setup_ms,
        (unsigned long long)out->keygen_bytes, out->keygen_ms);
    printf(
        "  storage/att/party: %zu B (%.3f MB) | peak RSS: %llu KB "
        "(P0=%llu KB, P1=%llu KB%s)\n",
        out->storage_bytes_per_att_party,
        (double)out->storage_bytes_per_att_party / 1e6,
        (unsigned long long)out->peak_rss_kb,
        (unsigned long long)out->p0_peak_rss_kb,
        (unsigned long long)out->p1_peak_rss_kb,
        out->rss_per_party ? "" : ", shared process");

    if (!single_role && getenv("TPC_RTT_REPORT") != NULL) {
        uint64_t tot_rtt0 = 0ULL;
        uint64_t tot_rtt1 = 0ULL;
        uint64_t tot_exch = 0ULL;
        uint64_t tot_ras0 = 0ULL;
        uint64_t tot_ras1 = 0ULL;
        uint64_t tot_rc0 = 0ULL;
        uint64_t tot_rc1 = 0ULL;
        uint64_t tot_cot_rtt0 = 0ULL;
        uint64_t tot_cot_rtt1 = 0ULL;
        uint64_t tot_ref = 0ULL;
        uint64_t tot_bytes = 0ULL;
        double tot_ms = 0.0;
        printf("\n  --- Setup + Keygen RTT breakdown (1 pairing) ---\n");
        printf("  %-14s %6s %6s %6s %6s %6s %7s %7s %5s %10s %8s\n",
               "category", "rttP0", "rttP1", "exch", "rasP0", "rasP1",
               "rcP0", "rcP1", "refil", "bytes", "ms");
        for (i = 0; i < TPC_OFF_NCAT; i++) {
            const tpc_off_meter_t *a = &m_setup[0][i];
            const tpc_off_meter_t *b = &m_setup[1][i];
            uint64_t by = a->sent + b->sent;
            if (by == 0ULL && a->sync_rtts == 0ULL &&
                b->sync_rtts == 0ULL) {
                continue;
            }
            printf(
                "  %-14s %6llu %6llu %6llu %6llu %6llu %7llu %7llu %5llu "
                "%10llu %8.1f\n",
                tpc_off_cat_name((tpc_off_cat_t)i),
                (unsigned long long)a->sync_rtts,
                (unsigned long long)b->sync_rtts,
                (unsigned long long)a->exchanges,
                (unsigned long long)a->recv_after_send,
                (unsigned long long)b->recv_after_send,
                (unsigned long long)a->recv_calls,
                (unsigned long long)b->recv_calls,
                (unsigned long long)a->cot_ferret_refills,
                (unsigned long long)by,
                cat_ms(m_setup[0], m_setup[1], (tpc_off_cat_t)i));
        }
        printf(
            "\n  --- Prep group RTT breakdown (%zu group(s) x %zu att) "
            "---\n",
            groups, A);
        printf(
            "  %-14s %6s %6s %6s %6s %6s %6s %6s %7s %7s %5s %10s %8s\n",
            "category", "rttP0", "rttP1", "exch", "rasP0", "rasP1",
            "cRtt0", "cRtt1", "rcP0", "rcP1", "refil", "bytes", "ms");
        for (i = 0; i < TPC_OFF_NCAT; i++) {
            const tpc_off_meter_t *a = &m[0][i];
            const tpc_off_meter_t *b = &m[1][i];
            uint64_t by = a->sent + b->sent;
            double ms = cat_ms(m[0], m[1], (tpc_off_cat_t)i);
            if (by == 0ULL && a->sync_rtts == 0ULL &&
                b->sync_rtts == 0ULL && a->recv_calls == 0ULL &&
                b->recv_calls == 0ULL) {
                continue;
            }
            tot_rtt0 += a->sync_rtts;
            tot_rtt1 += b->sync_rtts;
            tot_exch += a->exchanges;
            tot_ras0 += a->recv_after_send;
            tot_ras1 += b->recv_after_send;
            tot_rc0 += a->recv_calls;
            tot_rc1 += b->recv_calls;
            tot_cot_rtt0 += a->cot_sync_rtts;
            tot_cot_rtt1 += b->cot_sync_rtts;
            tot_ref += a->cot_ferret_refills;
            tot_bytes += by;
            tot_ms += ms;
            printf(
                "  %-14s %6llu %6llu %6llu %6llu %6llu %6llu %6llu %7llu "
                "%7llu %5llu %10llu %8.1f\n",
                tpc_off_cat_name((tpc_off_cat_t)i),
                (unsigned long long)a->sync_rtts,
                (unsigned long long)b->sync_rtts,
                (unsigned long long)a->exchanges,
                (unsigned long long)a->recv_after_send,
                (unsigned long long)b->recv_after_send,
                (unsigned long long)a->cot_sync_rtts,
                (unsigned long long)b->cot_sync_rtts,
                (unsigned long long)a->recv_calls,
                (unsigned long long)b->recv_calls,
                (unsigned long long)a->cot_ferret_refills,
                (unsigned long long)by, ms);
        }
        printf(
            "  %-14s %6llu %6llu %6llu %6llu %6llu %6llu %6llu %7llu "
            "%7llu %5llu %10llu %8.1f\n",
            "TOTAL", (unsigned long long)tot_rtt0,
            (unsigned long long)tot_rtt1, (unsigned long long)tot_exch,
            (unsigned long long)tot_ras0, (unsigned long long)tot_ras1,
            (unsigned long long)tot_cot_rtt0,
            (unsigned long long)tot_cot_rtt1, (unsigned long long)tot_rc0,
            (unsigned long long)tot_rc1, (unsigned long long)tot_ref,
            (unsigned long long)tot_bytes, tot_ms);
        printf(
            "  equiv full RTTs (exch/2 + (rasP0+rasP1)/2): %.1f | "
            "one-way flights: %llu\n",
            0.5 * (double)(tot_exch + tot_ras0 + tot_ras1),
            (unsigned long long)(tot_exch + tot_ras0 + tot_ras1));
    }

    return 0;
}

static void usage(const char *a)
{
    fprintf(
        stderr,
        "usage: %s [-l 44|65|87|all] [-s 40|64|both] [-n groups]\n"
        "          [-A attempts] [-b log2 batch]\n"
        "          [-p none|lan|wan50|mobile] [-t threads] [--seed N]\n"
        "          [--role 0|1 --listen [host:]port | --connect "
        "host:port]\n"
        "          [-c csv_file] [-T] [-S]\n",
        a);
}

int main(int argc, char **argv)
{
    tpc_level_t levels[3] = {TPC_LEVEL_44, TPC_LEVEL_65, TPC_LEVEL_87};
    size_t nlevels = 3U;
    unsigned secs[2] = {64U, 40U};
    size_t nsecs = 2U;
    size_t groups = 1U;
    size_t A_opt = 0U;
    int logb = 0;
    unsigned req_threads = 1U;
    uint64_t seed = 20261204ULL;
    const char *profile = "none";
    int role = -1;
    const char *listen_spec = NULL;
    const char *connect_spec = NULL;
    int use_standin = 0;
    int use_threads = 0;
    int single_role = 0;
    const char *csv_path = NULL;
    FILE *csv = NULL;
    remote_ctx_t rctx;
    bench_res_t res[6];
    size_t nres = 0U;
    size_t si;
    size_t li;
    int i;
    int rc = 1;

    memset(&rctx, 0, sizeof(rctx));
    rctx.lfd = -1;
    rctx.sync_net.rx_fd = rctx.sync_net.tx_fd = -1;

    for (i = 1; i < argc; i++) {
        if (i + 1 < argc && strcmp(argv[i], "-l") == 0) {
            const char *arg = argv[++i];
            if (strcmp(arg, "all") == 0) {
                levels[0] = TPC_LEVEL_44;
                levels[1] = TPC_LEVEL_65;
                levels[2] = TPC_LEVEL_87;
                nlevels = 3U;
            } else {
                int lv = atoi(arg);
                if (tpc_params_get((tpc_level_t)lv) == NULL) {
                    usage(argv[0]);
                    return 2;
                }
                levels[0] = (tpc_level_t)lv;
                nlevels = 1U;
            }
        } else if (i + 1 < argc && strcmp(argv[i], "-s") == 0) {
            const char *arg = argv[++i];
            if (strcmp(arg, "both") == 0) {
                secs[0] = 64U;
                secs[1] = 40U;
                nsecs = 2U;
            } else if (strcmp(arg, "64") == 0) {
                secs[0] = 64U;
                nsecs = 1U;
            } else if (strcmp(arg, "40") == 0) {
                secs[0] = 40U;
                nsecs = 1U;
            } else {
                usage(argv[0]);
                return 2;
            }
        } else if (i + 1 < argc && strcmp(argv[i], "-n") == 0) {
            groups = (size_t)strtoul(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "-A") == 0) {
            A_opt = (size_t)strtoul(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "-b") == 0) {
            logb = atoi(argv[++i]);
        } else if (i + 1 < argc && strcmp(argv[i], "-p") == 0) {
            profile = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "--seed") == 0) {
            seed = (uint64_t)strtoull(argv[++i], NULL, 10);
        } else if (i + 1 < argc &&
                   (strcmp(argv[i], "-t") == 0 ||
                    strcmp(argv[i], "--num-threads") == 0)) {
            if (parse_positive_uint(argv[++i], &req_threads) != 0) {
                fprintf(stderr, "bench_offline: invalid thread count\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--threads") == 0) {
            unsigned tmp_thr = 0U;
            if (i + 1 < argc &&
                parse_positive_uint(argv[i + 1], &tmp_thr) == 0) {
                req_threads = tmp_thr;
                i++;
            } else {
                use_threads = 1;
            }
        } else if (i + 1 < argc && strcmp(argv[i], "--role") == 0) {
            const char *rs = argv[++i];
            if (strcmp(rs, "0") == 0) {
                role = 0;
            } else if (strcmp(rs, "1") == 0) {
                role = 1;
            } else {
                fprintf(
                    stderr,
                    "bench_offline: --role must be 0 or 1 (got '%s')\n",
                    rs);
                return 2;
            }
        } else if (i + 1 < argc && strcmp(argv[i], "--listen") == 0) {
            listen_spec = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "--connect") == 0) {
            connect_spec = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "-c") == 0) {
            csv_path = argv[++i];
        } else if (strcmp(argv[i], "-T") == 0) {
            use_threads = 1;
        } else if (strcmp(argv[i], "-S") == 0) {
            use_standin = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (groups == 0U || (logb != 0 && (logb < 10 || logb > 24))) {
        usage(argv[0]);
        return 2;
    }
    {
        tpc_net_profile_t tmp_prof;
        if (tpc_net_profile_from_name(profile, &tmp_prof) != 0) {
            fprintf(stderr, "bench_offline: unknown profile '%s'\n",
                    profile);
            return 2;
        }
    }
    if (listen_spec != NULL && connect_spec != NULL) {
        fprintf(stderr,
                "bench_offline: --listen and --connect are mutually "
                "exclusive\n");
        return 2;
    }
    if (role >= 0) {
        if (listen_spec == NULL && connect_spec == NULL) {
            fprintf(stderr,
                    "bench_offline: --role requires --listen or "
                    "--connect\n");
            return 2;
        }
        if (use_threads || use_standin) {
            fprintf(stderr,
                    "bench_offline: --role cannot be combined with -T or "
                    "-S\n");
            return 2;
        }
        single_role = 1;
    } else if (listen_spec != NULL || connect_spec != NULL) {
        fprintf(stderr,
                "bench_offline: --listen / --connect require --role "
                "0|1\n");
        return 2;
    }

    if (req_threads == 1U) {
        (void)setenv("OMP_NUM_THREADS", "1", 1);
    } else {
        fprintf(stderr,
                "bench_offline: note: per-party offline backend "
                "(including OT extension) is single-threaded; running "
                "with 1 thread per party (requested %u)\n",
                req_threads);
    }

    if (single_role) {
        uint32_t lmask = 0U;
        uint32_t smask = 0U;
        for (li = 0U; li < nlevels; li++) {
            if (levels[li] == TPC_LEVEL_44) {
                lmask |= 1U;
            } else if (levels[li] == TPC_LEVEL_65) {
                lmask |= 2U;
            } else if (levels[li] == TPC_LEVEL_87) {
                lmask |= 4U;
            }
        }
        for (si = 0U; si < nsecs; si++) {
            if (secs[si] == 64U) {
                smask |= 1U;
            } else if (secs[si] == 40U) {
                smask |= 2U;
            }
        }
        rctx.role = role;
        if (listen_spec != NULL) {
            const char *bind_host;
            rctx.is_listener = 1;
            if (parse_host_port(listen_spec, 1, rctx.host,
                                sizeof(rctx.host), &rctx.port) != 0) {
                fprintf(stderr, "bench_offline: invalid --listen '%s'\n",
                        listen_spec);
                goto cleanup;
            }
            bind_host = (rctx.host[0] != '\0') ? rctx.host : NULL;
            if (tpc_net_tcp_listen(bind_host, rctx.port, &rctx.lfd,
                                   NULL) != 0) {
                fprintf(stderr, "bench_offline: failed to listen on %s\n",
                        listen_spec);
                goto cleanup;
            }
            if (tpc_net_tcp_accept(&rctx.sync_net, rctx.lfd,
                                   (uint8_t)role) != 0) {
                fprintf(stderr,
                        "bench_offline: accept sync connection failed\n");
                goto cleanup;
            }
        } else {
            rctx.is_listener = 0;
            if (parse_host_port(connect_spec, 0, rctx.host,
                                sizeof(rctx.host), &rctx.port) != 0) {
                fprintf(stderr, "bench_offline: invalid --connect '%s'\n",
                        connect_spec);
                goto cleanup;
            }
            if (tpc_net_tcp_connect(&rctx.sync_net, rctx.host, rctx.port,
                                    (uint8_t)role, 30000U) != 0) {
                fprintf(stderr, "bench_offline: failed to connect to %s\n",
                        connect_spec);
                goto cleanup;
            }
        }
        (void)tpc_net_set_profile_name(&rctx.sync_net, "none");
        (void)tpc_net_set_recv_timeout(&rctx.sync_net, 120000U);
        if (exchange_off_hello(&rctx.sync_net, role, lmask, smask, groups,
                               A_opt, logb, seed, profile) != 0) {
            goto cleanup;
        }
    }

    for (si = 0U; si < nsecs; si++) {
        for (li = 0U; li < nlevels; li++) {
            if (run_one(levels[li], secs[si], groups, A_opt, logb, profile,
                        req_threads, use_standin, use_threads,
                        single_role ? &rctx : NULL, &res[nres]) != 0) {
                goto cleanup;
            }
            nres++;
        }
    }

    printf(
        "\n=== Summary: per-attempt offline cost (both parties, "
        "decimal MB) ===\n");
    printf(
        "%-10s %3s %3s %2s %7s %6s %7s %7s %7s %7s %7s %7s %8s %8s %8s\n",
        "level", "s", "grp", "B", "triples", "GMW", "tables", "commit",
        "total", "spec", "m/spec", "p/spec", "ms/att", "P0cpu", "P1cpu");
    for (li = 0U; li < nres; li++) {
        const bench_res_t *r = &res[li];
        printf(
            "%-10s %3u %3zu %2d %7.2f %6.2f %7.2f %7.2f %7.2f %7.2f "
            "%7.3f %7.3f %8.1f %8.1f %8.1f\n",
            r->name, r->sec, r->A, r->bucket, r->triples_b / 1e6,
            r->gmw_b / 1e6, r->tables_b / 1e6, r->commits_b / 1e6,
            r->total_b / 1e6, r->spec_mb, (r->total_b / 1e6) / r->spec_mb,
            (r->priced_b / 1e6) / r->spec_mb, r->wall_ms, r->p0_cpu_ms,
            r->p1_cpu_ms);
    }
    if (csv_path != NULL) {
        long pos = 0;
        csv = fopen(csv_path, "a+");
        if (csv == NULL) {
            fprintf(stderr, "cannot open %s\n", csv_path);
            goto cleanup;
        }
        if (fseek(csv, 0, SEEK_END) == 0) {
            pos = ftell(csv);
        }
        if (pos == 0) {
            if (single_role) {
                fprintf(
                    csv,
                    "level,s,group_attempts,groups,bucket,triples_bytes,"
                    "gmw_bytes,flags_bytes,tables_bytes,commits_bytes,"
                    "coins_bytes,total_bytes,priced_bytes,spec_mb,"
                    "cot_bits,triple_bits,triples_ms,gmw_ms,tables_ms,"
                    "commits_ms,coins_ms,wall_ms,setup_bytes,keygen_bytes,"
                    "keygen_ms,peak_rss_kb,storage_bytes_per_att_party,"
                    "p0_peak_rss_kb,p1_peak_rss_kb,threads,p0_cpu_ms,"
                    "p1_cpu_ms,role\n");
            } else {
                fprintf(
                    csv,
                    "level,s,group_attempts,groups,bucket,triples_bytes,"
                    "gmw_bytes,flags_bytes,tables_bytes,commits_bytes,"
                    "coins_bytes,total_bytes,priced_bytes,spec_mb,"
                    "cot_bits,triple_bits,triples_ms,gmw_ms,tables_ms,"
                    "commits_ms,coins_ms,wall_ms,setup_bytes,keygen_bytes,"
                    "keygen_ms,peak_rss_kb,storage_bytes_per_att_party,"
                    "p0_peak_rss_kb,p1_peak_rss_kb,threads,p0_cpu_ms,"
                    "p1_cpu_ms\n");
            }
        }
        for (li = 0U; li < nres; li++) {
            const bench_res_t *r = &res[li];
            if (single_role) {
                fprintf(
                    csv,
                    "%d,%u,%zu,%zu,%d,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,"
                    "%.1f,%.2f,%.4f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,"
                    "%llu,%llu,%.2f,%llu,%zu,%llu,%llu,%u,%.2f,%.2f,%d\n",
                    (int)r->level, r->sec, r->A, r->groups, r->bucket,
                    r->triples_b, r->gmw_b, r->flags_b, r->tables_b,
                    r->commits_b, r->coins_b, r->total_b, r->priced_b,
                    r->spec_mb, r->c_meas_bits, r->t_meas_bits,
                    r->triples_ms, r->gmw_ms, r->tables_ms, r->commits_ms,
                    r->coins_ms, r->wall_ms,
                    (unsigned long long)r->setup_bytes,
                    (unsigned long long)r->keygen_bytes, r->keygen_ms,
                    (unsigned long long)r->peak_rss_kb,
                    r->storage_bytes_per_att_party,
                    (unsigned long long)r->p0_peak_rss_kb,
                    (unsigned long long)r->p1_peak_rss_kb, r->threads,
                    r->p0_cpu_ms, r->p1_cpu_ms, r->role);
            } else {
                fprintf(
                    csv,
                    "%d,%u,%zu,%zu,%d,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,"
                    "%.1f,%.2f,%.4f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,"
                    "%llu,%llu,%.2f,%llu,%zu,%llu,%llu,%u,%.2f,%.2f\n",
                    (int)r->level, r->sec, r->A, r->groups, r->bucket,
                    r->triples_b, r->gmw_b, r->flags_b, r->tables_b,
                    r->commits_b, r->coins_b, r->total_b, r->priced_b,
                    r->spec_mb, r->c_meas_bits, r->t_meas_bits,
                    r->triples_ms, r->gmw_ms, r->tables_ms, r->commits_ms,
                    r->coins_ms, r->wall_ms,
                    (unsigned long long)r->setup_bytes,
                    (unsigned long long)r->keygen_bytes, r->keygen_ms,
                    (unsigned long long)r->peak_rss_kb,
                    r->storage_bytes_per_att_party,
                    (unsigned long long)r->p0_peak_rss_kb,
                    (unsigned long long)r->p1_peak_rss_kb, r->threads,
                    r->p0_cpu_ms, r->p1_cpu_ms);
            }
        }
        fclose(csv);
    }
    if (nsecs > 1U || secs[0] == 40U) {
        printf(
            "Note: at s = 40, AND triple bucketing uses B = 3 while "
            "table gates (kappa'=68, [27,16,6]) and commitments "
            "(tau=9, T=68) retain s = 64 parameters.\n");
    }
    rc = 0;

cleanup:
    if (rctx.lfd >= 0) {
        close(rctx.lfd);
    }
    tpc_net_close(&rctx.sync_net);
    return rc;
}
