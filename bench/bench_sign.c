/*
 * End-to-end two-party ML-DSA signing benchmark and FIPS 204 baseline.
 *
 * Runs two signing parties (P0 and P1) over loopback TCP as separate OS
 * processes by default (or as threads with -T). Uses the full malicious
 * two-party offline preprocessing path (distributed key generation and
 * group preparation) by default, or an optional seeded dealer stand-in
 * (-D) for high-volume online/WAN sweeps. Online signing runs M messages
 * with K parallel attempts per request under a chosen WAN profile (lan,
 * wan50, mobile, or TPC_NET_PROFILE).
 *
 * Outputs one CSV row per signature (plus one FIPS 204 single-party
 * baseline row from mldsa-native on the same hardware) and a summary
 * with median, p95, and mean.
 *
 * Usage:
 *   bench_sign [-l 44|65|87] [-s 64|40] [-p none|lan|wan50|mobile]
 *              [-M messages] [-K attempts] [-A group_size]
 *              [-F fips_iters] [--seed N] [-T] [-D] [--fips-only]
 *              [--role 0|1 --listen [host:]port | --connect host:port]
 *              [--state-dir dir | --no-state] [-c rows.csv]
 *              [-S summary.csv]
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "dealer.h"
#include "fips204.h"
#include "net.h"
#include "offline/offline.h"
#include "params.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif
#include "tpc.h"

#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET

typedef struct {
    tpc_level_t level;
    unsigned int sec;
    const char *profile;
    size_t M;
    size_t K;
    size_t A;
    size_t fips_iters;
    uint64_t seed;
    int use_threads;
    int use_dealer;
    int fips_only;
    int no_state;
    int role;
    const char *listen_spec;
    const char *connect_spec;
    const char *state_dir;
    const char *rows_csv;
    const char *summary_csv;
} cfg_t;

typedef struct {
    uint32_t sig_idx;
    uint32_t requests;
    uint32_t attempts;
    uint32_t rounds;
    uint32_t last_rounds;
    uint64_t r1_bytes;
    uint64_t r2_bytes;
    uint64_t r3_bytes;
    uint64_t r1_recv;
    uint64_t r2_recv;
    uint64_t r3_recv;
    uint64_t r1_payload;
    uint64_t r2_payload;
    uint64_t r3_payload;
    uint64_t online_ns;
    uint64_t durable_ns;
    int verified;
    uint8_t sig_hash[32];
} party_sig_rec_t;

typedef struct {
    int rc;
    uint64_t setup_bytes;
    uint64_t setup_recv;
    uint64_t setup_ns;
    uint64_t keygen_bytes;
    uint64_t keygen_recv;
    uint64_t keygen_ns;
    uint64_t prep_ns;
    uint64_t prepared_attempts;
    uint64_t peak_rss_kb;
    tpc_off_meter_t meters[TPC_OFF_NCAT];
} party_hdr_t;

typedef struct {
    double median;
    double p95;
    double mean;
} stats_t;

typedef struct {
    stats_t sign_ms;
    stats_t verify_ms;
    size_t iters;
    size_t verified;
} fips_res_t;

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static stats_t compute_stats(const double *vals, size_t n)
{
    stats_t st;
    double *copy;
    double sum = 0.0;
    size_t i;
    memset(&st, 0, sizeof(st));
    if (n == 0U) {
        return st;
    }
    copy = (double *)malloc(n * sizeof(double));
    if (copy == NULL) {
        return st;
    }
    for (i = 0U; i < n; i++) {
        copy[i] = vals[i];
        sum += vals[i];
    }
    qsort(copy, n, sizeof(double), cmp_double);
    st.mean = sum / (double)n;
    if ((n & 1U) != 0U) {
        st.median = copy[n / 2U];
    } else {
        st.median = 0.5 * (copy[n / 2U - 1U] + copy[n / 2U]);
    }
    {
        size_t idx = (size_t)((95U * n + 99U) / 100U);
        if (idx > 0U) {
            idx--;
        }
        if (idx >= n) {
            idx = n - 1U;
        }
        st.p95 = copy[idx];
    }
    free(copy);
    return st;
}

static uint64_t get_peak_rss_kb(void)
{
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return 0ULL;
    }
    return (ru.ru_maxrss > 0) ? (uint64_t)ru.ru_maxrss : 0ULL;
}

static void derive_msg(uint8_t out[32], uint64_t seed, size_t idx)
{
    uint64_t x = seed ^ ((uint64_t)idx * 0x9E3779B97F4A7C15ULL);
    size_t i;
    for (i = 0U; i < 32U; i++) {
        x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
        x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
        x ^= (x >> 31);
        out[i] = (uint8_t)(x & 0xFFU);
    }
}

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

/* Exchange a 1-byte barrier on the unemulated sync TCP socket. */
static int sync_barrier(tpc_net_t *sync_net)
{
    uint8_t tx = 0xA5U;
    uint8_t rx = 0U;
    if (tpc_net_exchange(sync_net, &tx, 1U, &rx, 1U) != 0) {
        return -1;
    }
    return (rx == 0xA5U) ? 0 : -1;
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

#define SIGN_HELLO_BYTES 64U
#define SIGN_HELLO_VER 1U

static int exchange_sign_hello(tpc_net_t *sync_net, const cfg_t *cfg,
                               size_t resolved_A)
{
    uint8_t tx[SIGN_HELLO_BYTES];
    uint8_t rx[SIGN_HELLO_BYTES];
    size_t plen;
    uint32_t p_ver;
    uint8_t p_role;
    uint8_t p_dealer;
    uint32_t p_level;
    uint32_t p_sec;
    uint64_t p_seed;
    uint32_t p_K;
    uint32_t p_M;
    uint32_t p_A;
    char p_prof[17];

    memset(tx, 0, sizeof(tx));
    tx[0] = 'T';
    tx[1] = 'P';
    tx[2] = 'C';
    tx[3] = 'S';
    put_le32(tx + 4, SIGN_HELLO_VER);
    tx[8] = (uint8_t)cfg->role;
    tx[9] = (uint8_t)(cfg->use_dealer ? 1U : 0U);
    put_le32(tx + 12, (uint32_t)cfg->level);
    put_le32(tx + 16, (uint32_t)cfg->sec);
    put_le64(tx + 20, cfg->seed);
    put_le32(tx + 28, (uint32_t)cfg->K);
    put_le32(tx + 32, (uint32_t)cfg->M);
    put_le32(tx + 36, (uint32_t)resolved_A);
    plen = strlen(cfg->profile);
    if (plen > 15U) {
        plen = 15U;
    }
    memcpy(tx + 40, cfg->profile, plen);

    if (tpc_net_exchange(sync_net, tx, sizeof(tx), rx, sizeof(rx)) != 0) {
        fprintf(stderr, "bench_sign: parameter hello exchange failed\n");
        return -1;
    }
    if (memcmp(rx, "TPCS", 4U) != 0) {
        fprintf(stderr, "bench_sign: invalid peer hello magic\n");
        return -1;
    }
    p_ver = get_le32(rx + 4);
    p_role = rx[8];
    p_dealer = rx[9];
    p_level = get_le32(rx + 12);
    p_sec = get_le32(rx + 16);
    p_seed = get_le64(rx + 20);
    p_K = get_le32(rx + 28);
    p_M = get_le32(rx + 32);
    p_A = get_le32(rx + 36);
    memcpy(p_prof, rx + 40, 16U);
    p_prof[16] = '\0';

    if (p_ver != SIGN_HELLO_VER) {
        fprintf(stderr, "bench_sign: hello version mismatch (%u vs %u)\n",
                (unsigned)SIGN_HELLO_VER, (unsigned)p_ver);
        return -1;
    }
    if (p_role != (uint8_t)(1 - cfg->role)) {
        fprintf(stderr,
                "bench_sign: role mismatch (local=%d, peer=%u; roles must "
                "be 0 and 1)\n",
                cfg->role, (unsigned)p_role);
        return -1;
    }
    if (p_level != (uint32_t)cfg->level || p_sec != (uint32_t)cfg->sec ||
        p_seed != cfg->seed || p_K != (uint32_t)cfg->K ||
        p_M != (uint32_t)cfg->M || p_A != (uint32_t)resolved_A ||
        p_dealer != (uint8_t)(cfg->use_dealer ? 1U : 0U) ||
        strcmp(p_prof, cfg->profile) != 0) {
        fprintf(stderr,
                "bench_sign: parameter mismatch between parties:\n"
                "  local: level=%d s=%u seed=%llu K=%zu M=%zu A=%zu "
                "dealer=%d profile=%s\n"
                "  peer:  level=%u s=%u seed=%llu K=%u M=%u A=%u "
                "dealer=%u profile=%s\n",
                (int)cfg->level, cfg->sec, (unsigned long long)cfg->seed,
                cfg->K, cfg->M, resolved_A, cfg->use_dealer, cfg->profile,
                (unsigned)p_level, (unsigned)p_sec,
                (unsigned long long)p_seed, (unsigned)p_K, (unsigned)p_M,
                (unsigned)p_A, (unsigned)p_dealer, p_prof);
        return -1;
    }
    return 0;
}

/*
 * Single-party FIPS 204 signing and verification benchmark using
 * vendored mldsa-native on the same machine.
 */
static int run_fips_baseline(tpc_level_t lv, size_t iters, uint64_t seed,
                             fips_res_t *out)
{
    const tpc_params_t *p = tpc_params_get(lv);
    uint8_t kseed[MLDSA_SEEDBYTES];
    uint8_t rnd[MLDSA_RNDBYTES];
    uint8_t pk[TPC_MAX_PK_BYTES];
    uint8_t sk[TPC_MAX_SK_BYTES];
    uint8_t sig[TPC_MAX_SIG_BYTES];
    const uint8_t pre[2] = {0x00U, 0x00U};
    double *sign_ms = NULL;
    double *ver_ms = NULL;
    size_t i;
    size_t ok = 0U;

    if (p == NULL || iters == 0U) {
        return -1;
    }
    derive_msg(kseed, seed ^ 0xF1B5204ULL, 0U);
    memset(rnd, 0, sizeof(rnd));
    if (tpc_fips_keypair(p, pk, sk, kseed) != 0) {
        return -1;
    }
    sign_ms = (double *)malloc(iters * sizeof(double));
    ver_ms = (double *)malloc(iters * sizeof(double));
    if (sign_ms == NULL || ver_ms == NULL) {
        free(sign_ms);
        free(ver_ms);
        return -1;
    }

    for (i = 0U; i < iters; i++) {
        uint8_t msg[32];
        uint64_t t0;
        uint64_t t1;
        uint64_t t2;
        int rc = -1;
        int vrc = -1;
        derive_msg(msg, seed, i);
        t0 = tpc_net_now_ns();
        switch (lv) {
            case TPC_LEVEL_44:
                rc = PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(
                    sig, msg, sizeof(msg), pre, sizeof(pre), rnd, sk, 0);
                break;
            case TPC_LEVEL_65:
                rc = PQCP_MLDSA_NATIVE_MLDSA65_signature_internal(
                    sig, msg, sizeof(msg), pre, sizeof(pre), rnd, sk, 0);
                break;
            case TPC_LEVEL_87:
                rc = PQCP_MLDSA_NATIVE_MLDSA87_signature_internal(
                    sig, msg, sizeof(msg), pre, sizeof(pre), rnd, sk, 0);
                break;
            default:
                rc = -1;
                break;
        }
        t1 = tpc_net_now_ns();
        if (rc != 0) {
            free(sign_ms);
            free(ver_ms);
            return -1;
        }
        vrc = tpc_fips_verify(p, sig, msg, sizeof(msg), NULL, 0U, pk);
        t2 = tpc_net_now_ns();
        sign_ms[i] = (double)(t1 - t0) / 1e6;
        ver_ms[i] = (double)(t2 - t1) / 1e6;
        if (vrc) {
            ok++;
        }
    }

    memset(out, 0, sizeof(*out));
    out->sign_ms = compute_stats(sign_ms, iters);
    out->verify_ms = compute_stats(ver_ms, iters);
    out->iters = iters;
    out->verified = ok;
    free(sign_ms);
    free(ver_ms);
    return (ok == iters) ? 0 : -1;
}

typedef struct {
    const cfg_t *cfg;
    uint8_t id;
    int off_lfd;
    int onl_lfd;
    int sync_lfd;
    uint16_t off_port;
    uint16_t onl_port;
    uint16_t sync_port;
    party_hdr_t *hdr;
    party_sig_rec_t *recs;
} party_arg_t;

/* Internal party helper to release unused dealer-generated peer material.
 */
tpc_attempt_data_t *tpc_party_consume(tpc_party_t *P, uint32_t att);

static size_t default_group_size(const tpc_params_t *p, unsigned int sec)
{
    if (sec >= 64U) {
        return tpc_off_default_group(p);
    }
    return 2U;
}

static int run_party_connected(const cfg_t *cfg, uint8_t id,
                               tpc_net_t *off_net, tpc_net_t *onl_net,
                               tpc_net_t *sync_net, party_hdr_t *hdr,
                               party_sig_rec_t *recs)
{
    const tpc_params_t *p = tpc_params_get(cfg->level);
    tpc_party_t *P = NULL;
    tpc_party_t *P_dummy = NULL;
    tpc_off_t *off = NULL;
    tpc_dealer_t *dealer = NULL;
    uint32_t *pool = NULL;
    size_t pool_cap = 0U;
    size_t pool_head = 0U;
    size_t pool_tail = 0U;
    size_t A;
    size_t m;
    int rc = -1;

    memset(hdr, 0, sizeof(*hdr));
    hdr->rc = -1;

    if (p == NULL) {
        return -1;
    }
    A = (cfg->A != 0U) ? cfg->A : default_group_size(p, cfg->sec);

    /* Offline and sync sockets always run without WAN delay; online uses
     * the chosen profile. */
    if (tpc_net_set_profile_name(off_net, "none") != 0 ||
        tpc_net_set_profile_name(sync_net, "none") != 0 ||
        tpc_net_set_profile_name(onl_net, cfg->profile) != 0) {
        goto cleanup;
    }

    P = tpc_party_new(p, id);
    if (P == NULL) {
        goto cleanup;
    }
    if (cfg->state_dir != NULL) {
        char state_path[512];
        int sn = snprintf(state_path, sizeof(state_path), "%s/p%u.state",
                          cfg->state_dir, (unsigned int)id);
        if (sn < 0 || (size_t)sn >= sizeof(state_path)) {
            goto cleanup;
        }
        (void)unlink(state_path);
        if (tpc_party_set_state_file(P, state_path) != 0) {
            fprintf(
                stderr,
                "bench_sign: party %u failed to attach state file %s\n",
                (unsigned int)id, state_path);
            goto cleanup;
        }
    } else {
#ifdef TPC_TESTING
        tpc_test_party_allow_no_state(P, 1);
#else
        fprintf(stderr,
                "bench_sign: --no-state requires a TPC_TESTING build\n");
        goto cleanup;
#endif
    }

    if (cfg->use_dealer) {
        uint8_t dseed[32];
        uint8_t kseed[32];
        tpc_party_t *p0_ptr;
        tpc_party_t *p1_ptr;
        P->sec = cfg->sec;
        P_dummy = tpc_party_new(p, (uint8_t)(1U - id));
        if (P_dummy == NULL) {
            goto cleanup;
        }
        P_dummy->sec = cfg->sec;
        derive_msg(dseed, cfg->seed ^ 0xD3A13E01ULL, 0U);
        derive_msg(kseed, cfg->seed ^ 0x4E763102ULL, 0U);
        dealer = tpc_dealer_new(p, dseed);
        if (dealer == NULL) {
            goto cleanup;
        }
        p0_ptr = (id == 0U) ? P : P_dummy;
        p1_ptr = (id == 0U) ? P_dummy : P;
        if (tpc_dealer_keygen(dealer, p0_ptr, p1_ptr, kseed, NULL) != 0) {
            goto cleanup;
        }
    } else {
        tpc_off_opts_t opts;
        uint64_t t0;
        uint64_t b0;
        uint64_t rb0;
        memset(&opts, 0, sizeof(opts));
        opts.sec = cfg->sec;

        if (sync_barrier(sync_net) != 0) {
            goto cleanup;
        }
        b0 = off_net->total_bytes_sent;
        rb0 = off_net->total_bytes_recv;
        t0 = tpc_net_now_ns();
        off = tpc_off_new(p, id, off_net, &opts);
        hdr->setup_ns = tpc_net_now_ns() - t0;
        hdr->setup_bytes = off_net->total_bytes_sent - b0;
        hdr->setup_recv = off_net->total_bytes_recv - rb0;
        if (off == NULL) {
            goto cleanup;
        }

        if (sync_barrier(sync_net) != 0) {
            goto cleanup;
        }
        b0 = off_net->total_bytes_sent;
        rb0 = off_net->total_bytes_recv;
        t0 = tpc_net_now_ns();
        if (tpc_off_keygen(off, P) != 0) {
            goto cleanup;
        }
        hdr->keygen_ns = tpc_net_now_ns() - t0;
        hdr->keygen_bytes = off_net->total_bytes_sent - b0;
        hdr->keygen_recv = off_net->total_bytes_recv - rb0;

        tpc_off_reset_meters(off);
    }

    pool_cap = A + cfg->K + 64U;
    pool = (uint32_t *)calloc(pool_cap, sizeof(uint32_t));
    if (pool == NULL) {
        goto cleanup;
    }

    for (m = 0U; m < cfg->M; m++) {
        uint8_t msg[32];
        uint8_t sig[TPC_MAX_SIG_BYTES];
        party_sig_rec_t rec;
        int done = 0;

        derive_msg(msg, cfg->seed, m);
        memset(&rec, 0, sizeof(rec));
        rec.sig_idx = (uint32_t)m;

        while (!done) {
            uint32_t req_atts[TPC_MAX_REQUEST_ATTEMPTS];
            size_t k;
            size_t chosen = 0U;
            uint64_t t0;
            uint64_t dt;
            int src;

            while ((pool_tail - pool_head) < cfg->K) {
                /* One refill adds K attempts (dealer) or A (one group). */
                const size_t refill = cfg->use_dealer ? cfg->K : A;
                if (pool_tail + refill > pool_cap) {
                    size_t avail = pool_tail - pool_head;
                    if (pool_head > 0U && avail > 0U) {
                        memmove(pool, pool + pool_head,
                                avail * sizeof(uint32_t));
                    }
                    pool_head = 0U;
                    pool_tail = avail;
                    if (pool_tail + refill > pool_cap) {
                        size_t ncap = (pool_tail + refill) * 2U;
                        uint32_t *np = (uint32_t *)realloc(
                            pool, ncap * sizeof(uint32_t));
                        if (np == NULL) {
                            goto cleanup;
                        }
                        pool = np;
                        pool_cap = ncap;
                    }
                }
                if (cfg->use_dealer) {
                    tpc_party_t *p0_ptr = (id == 0U) ? P : P_dummy;
                    tpc_party_t *p1_ptr = (id == 0U) ? P_dummy : P;
                    for (k = 0U; k < cfg->K; k++) {
                        uint32_t att = 0U;
                        if (tpc_dealer_prepare(dealer, p0_ptr, p1_ptr,
                                               &att, NULL) != 0) {
                            goto cleanup;
                        }
                        /* Free unused dummy peer attempt immediately. */
                        tpc_attempt_free(p,
                                         tpc_party_consume(P_dummy, att));
                        pool[pool_tail++] = att;
                    }
                } else {
                    uint32_t grp[64];
                    uint64_t pt0;
                    if (sync_barrier(sync_net) != 0) {
                        goto cleanup;
                    }
                    pt0 = tpc_net_now_ns();
                    if (tpc_off_prepare_group(off, P, A, grp) != 0) {
                        goto cleanup;
                    }
                    hdr->prep_ns += tpc_net_now_ns() - pt0;
                    hdr->prepared_attempts += A;
                    for (k = 0U; k < A; k++) {
                        pool[pool_tail++] = grp[k];
                    }
                }
            }

            for (k = 0U; k < cfg->K; k++) {
                req_atts[k] = pool[pool_head++];
            }

            if (sync_barrier(sync_net) != 0) {
                goto cleanup;
            }
            tpc_net_reset_stats(onl_net);
            {
                uint64_t sync0 = P->state_sync_ns;
                t0 = tpc_net_now_ns();
                src = tpc_sign(P, onl_net, msg, sizeof(msg), NULL, 0U,
                               req_atts, cfg->K, sig, &chosen);
                dt = tpc_net_now_ns() - t0;
                rec.durable_ns += P->state_sync_ns - sync0;
            }

            if (src != TPC_SIGNED && src != TPC_REJECTED) {
                fprintf(stderr,
                        "bench_sign: party %u tpc_sign failed (rc=%d)\n",
                        (unsigned int)id, src);
                goto cleanup;
            }

            rec.requests++;
            rec.attempts += (uint32_t)cfg->K;
            rec.rounds += (uint32_t)onl_net->round_count;
            rec.last_rounds = (uint32_t)onl_net->round_count;
            rec.online_ns += dt;
            if (onl_net->rounds_recorded >= 1U) {
                rec.r1_bytes += onl_net->rounds[0].bytes_sent;
                rec.r1_recv += onl_net->rounds[0].bytes_recv;
                rec.r1_payload += onl_net->rounds[0].payload_bytes_sent;
            }
            if (onl_net->rounds_recorded >= 2U) {
                rec.r2_bytes += onl_net->rounds[1].bytes_sent;
                rec.r2_recv += onl_net->rounds[1].bytes_recv;
                rec.r2_payload += onl_net->rounds[1].payload_bytes_sent;
            }
            if (onl_net->rounds_recorded >= 3U) {
                rec.r3_bytes += onl_net->rounds[2].bytes_sent;
                rec.r3_recv += onl_net->rounds[2].bytes_recv;
                rec.r3_payload += onl_net->rounds[2].payload_bytes_sent;
            }

            if (src == TPC_SIGNED) {
                rec.verified = tpc_fips_verify(p, sig, msg, sizeof(msg),
                                               NULL, 0U, P->pk);
                tpc_fips_h2(rec.sig_hash, 32U, sig, p->sig_bytes, NULL,
                            0U);
                done = 1;
            }
        }
        recs[m] = rec;
    }

    if (off != NULL) {
        tpc_off_get_meters(off, hdr->meters);
    }
    hdr->peak_rss_kb = get_peak_rss_kb();
    hdr->rc = 0;
    rc = 0;

cleanup:
    free(pool);
    tpc_off_free(off);
    tpc_dealer_free(dealer);
    tpc_party_free(P);
    tpc_party_free(P_dummy);
    return rc;
}

static int run_party(const party_arg_t *arg)
{
    tpc_net_t off_net;
    tpc_net_t onl_net;
    tpc_net_t sync_net;
    int rc = -1;

    memset(&off_net, 0, sizeof(off_net));
    memset(&onl_net, 0, sizeof(onl_net));
    memset(&sync_net, 0, sizeof(sync_net));
    off_net.rx_fd = off_net.tx_fd = -1;
    onl_net.rx_fd = onl_net.tx_fd = -1;
    sync_net.rx_fd = sync_net.tx_fd = -1;

    if (arg->id == 0U) {
        if (tpc_net_tcp_accept(&off_net, arg->off_lfd, 0U) != 0 ||
            tpc_net_tcp_accept(&onl_net, arg->onl_lfd, 0U) != 0 ||
            tpc_net_tcp_accept(&sync_net, arg->sync_lfd, 0U) != 0) {
            goto cleanup;
        }
    } else {
        if (tpc_net_tcp_connect(&off_net, "127.0.0.1", arg->off_port, 1U,
                                10000U) != 0 ||
            tpc_net_tcp_connect(&onl_net, "127.0.0.1", arg->onl_port, 1U,
                                10000U) != 0 ||
            tpc_net_tcp_connect(&sync_net, "127.0.0.1", arg->sync_port, 1U,
                                10000U) != 0) {
            goto cleanup;
        }
    }

    rc = run_party_connected(arg->cfg, arg->id, &off_net, &onl_net,
                             &sync_net, arg->hdr, arg->recs);

cleanup:
    tpc_net_close(&onl_net);
    tpc_net_close(&off_net);
    tpc_net_close(&sync_net);
    return rc;
}

static int run_single_role(const cfg_t *cfg, party_hdr_t *hdr,
                           party_sig_rec_t *recs)
{
    const tpc_params_t *p = tpc_params_get(cfg->level);
    tpc_net_t off_net;
    tpc_net_t onl_net;
    tpc_net_t sync_net;
    char host[256];
    uint16_t port = 0U;
    uint8_t role = (uint8_t)cfg->role;
    size_t resolved_A;
    int lfd = -1;
    int rc = -1;

    memset(&off_net, 0, sizeof(off_net));
    memset(&onl_net, 0, sizeof(onl_net));
    memset(&sync_net, 0, sizeof(sync_net));
    off_net.rx_fd = off_net.tx_fd = -1;
    onl_net.rx_fd = onl_net.tx_fd = -1;
    sync_net.rx_fd = sync_net.tx_fd = -1;

    if (p == NULL) {
        return -1;
    }
    resolved_A = (cfg->A != 0U) ? cfg->A : default_group_size(p, cfg->sec);

    if (cfg->listen_spec != NULL) {
        const char *bind_host;
        if (parse_host_port(cfg->listen_spec, 1, host, sizeof(host),
                            &port) != 0) {
            fprintf(stderr, "bench_sign: invalid --listen '%s'\n",
                    cfg->listen_spec);
            return -1;
        }
        bind_host = (host[0] != '\0') ? host : NULL;
        if (tpc_net_tcp_listen(bind_host, port, &lfd, NULL) != 0) {
            fprintf(stderr, "bench_sign: failed to listen on %s\n",
                    cfg->listen_spec);
            return -1;
        }
        if (tpc_net_tcp_accept(&sync_net, lfd, role) != 0) {
            fprintf(stderr, "bench_sign: accept sync connection failed\n");
            goto cleanup;
        }
        (void)tpc_net_set_profile_name(&sync_net, "none");
        (void)tpc_net_set_recv_timeout(&sync_net, 120000U);
        if (exchange_sign_hello(&sync_net, cfg, resolved_A) != 0) {
            goto cleanup;
        }
        if (tpc_net_tcp_accept(&off_net, lfd, role) != 0 ||
            sync_barrier(&sync_net) != 0 ||
            tpc_net_tcp_accept(&onl_net, lfd, role) != 0 ||
            sync_barrier(&sync_net) != 0) {
            fprintf(stderr,
                    "bench_sign: accept peer data channels failed\n");
            goto cleanup;
        }
        close(lfd);
        lfd = -1;
    } else {
        if (parse_host_port(cfg->connect_spec, 0, host, sizeof(host),
                            &port) != 0) {
            fprintf(stderr, "bench_sign: invalid --connect '%s'\n",
                    cfg->connect_spec);
            return -1;
        }
        if (tpc_net_tcp_connect(&sync_net, host, port, role, 30000U) !=
            0) {
            fprintf(stderr, "bench_sign: failed to connect to %s\n",
                    cfg->connect_spec);
            goto cleanup;
        }
        (void)tpc_net_set_profile_name(&sync_net, "none");
        (void)tpc_net_set_recv_timeout(&sync_net, 120000U);
        if (exchange_sign_hello(&sync_net, cfg, resolved_A) != 0) {
            goto cleanup;
        }
        if (tpc_net_tcp_connect(&off_net, host, port, role, 30000U) != 0 ||
            sync_barrier(&sync_net) != 0 ||
            tpc_net_tcp_connect(&onl_net, host, port, role, 30000U) != 0 ||
            sync_barrier(&sync_net) != 0) {
            fprintf(stderr,
                    "bench_sign: connect peer data channels failed\n");
            goto cleanup;
        }
    }

    rc = run_party_connected(cfg, role, &off_net, &onl_net, &sync_net, hdr,
                             recs);

cleanup:
    if (lfd >= 0) {
        close(lfd);
    }
    tpc_net_close(&onl_net);
    tpc_net_close(&off_net);
    tpc_net_close(&sync_net);
    return rc;
}

static void *thread_entry(void *v)
{
    party_arg_t *a = (party_arg_t *)v;
    (void)run_party(a);
    return NULL;
}

static int run_pair_threads(const cfg_t *cfg, party_hdr_t hdr[2],
                            party_sig_rec_t *recs[2])
{
    int off_lfd = -1;
    int onl_lfd = -1;
    int sync_lfd = -1;
    uint16_t off_port = 0U;
    uint16_t onl_port = 0U;
    uint16_t sync_port = 0U;
    party_arg_t args[2];
    pthread_t th[2];
    int i;

    if (tpc_net_tcp_listen("127.0.0.1", 0U, &off_lfd, &off_port) != 0 ||
        tpc_net_tcp_listen("127.0.0.1", 0U, &onl_lfd, &onl_port) != 0 ||
        tpc_net_tcp_listen("127.0.0.1", 0U, &sync_lfd, &sync_port) != 0) {
        if (off_lfd >= 0) {
            close(off_lfd);
        }
        if (onl_lfd >= 0) {
            close(onl_lfd);
        }
        if (sync_lfd >= 0) {
            close(sync_lfd);
        }
        return -1;
    }

    for (i = 0; i < 2; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].cfg = cfg;
        args[i].id = (uint8_t)i;
        args[i].off_lfd = off_lfd;
        args[i].onl_lfd = onl_lfd;
        args[i].sync_lfd = sync_lfd;
        args[i].off_port = off_port;
        args[i].onl_port = onl_port;
        args[i].sync_port = sync_port;
        args[i].hdr = &hdr[i];
        args[i].recs = recs[i];
        if (pthread_create(&th[i], NULL, thread_entry, &args[i]) != 0) {
            close(off_lfd);
            close(onl_lfd);
            close(sync_lfd);
            return -1;
        }
    }
    for (i = 0; i < 2; i++) {
        (void)pthread_join(th[i], NULL);
    }
    close(off_lfd);
    close(onl_lfd);
    close(sync_lfd);
    return (hdr[0].rc == 0 && hdr[1].rc == 0) ? 0 : -1;
}

static int run_pair_procs(const cfg_t *cfg, party_hdr_t hdr[2],
                          party_sig_rec_t *recs[2])
{
    int off_lfd = -1;
    int onl_lfd = -1;
    int sync_lfd = -1;
    uint16_t off_port = 0U;
    uint16_t onl_port = 0U;
    uint16_t sync_port = 0U;
    int pfd[2][2];
    pid_t pids[2];
    int i;
    int ok = 1;

    if (tpc_net_tcp_listen("127.0.0.1", 0U, &off_lfd, &off_port) != 0 ||
        tpc_net_tcp_listen("127.0.0.1", 0U, &onl_lfd, &onl_port) != 0 ||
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
            party_arg_t arg;
            party_hdr_t chdr;
            party_sig_rec_t *crecs =
                (party_sig_rec_t *)calloc(cfg->M, sizeof(party_sig_rec_t));
            int crc;

            close(pfd[0][0]);
            close(pfd[1][0]);
            close(pfd[1 - i][1]);
            if (i == 1) {
                close(off_lfd);
                close(onl_lfd);
                close(sync_lfd);
                off_lfd = onl_lfd = sync_lfd = -1;
            }
            if (crecs == NULL) {
                _exit(1);
            }
            memset(&arg, 0, sizeof(arg));
            arg.cfg = cfg;
            arg.id = (uint8_t)i;
            arg.off_lfd = off_lfd;
            arg.onl_lfd = onl_lfd;
            arg.sync_lfd = sync_lfd;
            arg.off_port = off_port;
            arg.onl_port = onl_port;
            arg.sync_port = sync_port;
            arg.hdr = &chdr;
            arg.recs = crecs;

            crc = run_party(&arg);
            if (i == 0) {
                close(off_lfd);
                close(onl_lfd);
                close(sync_lfd);
            }
            (void)write_all_fd(pfd[i][1], &chdr, sizeof(chdr));
            if (crc == 0) {
                (void)write_all_fd(pfd[i][1], crecs,
                                   cfg->M * sizeof(party_sig_rec_t));
            }
            close(pfd[i][1]);
            free(crecs);
            _exit(crc == 0 ? 0 : 1);
        }
        pids[i] = pid;
    }

    close(off_lfd);
    close(onl_lfd);
    close(sync_lfd);
    close(pfd[0][1]);
    close(pfd[1][1]);

    for (i = 0; i < 2; i++) {
        if (ok) {
            if (read_all_fd(pfd[i][0], &hdr[i], sizeof(hdr[i])) != 0) {
                ok = 0;
            } else if (hdr[i].rc == 0) {
                if (read_all_fd(pfd[i][0], recs[i],
                                cfg->M * sizeof(party_sig_rec_t)) != 0) {
                    ok = 0;
                }
            } else {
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
    return (ok && hdr[0].rc == 0 && hdr[1].rc == 0) ? 0 : -1;

fail_fds:
    if (off_lfd >= 0) {
        close(off_lfd);
    }
    if (onl_lfd >= 0) {
        close(onl_lfd);
    }
    if (sync_lfd >= 0) {
        close(sync_lfd);
    }
    return -1;
}

static FILE *open_csv_append_or_new(const char *path, const char *header)
{
    FILE *fp;
    long pos = 0;
    fp = fopen(path, "a+");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) == 0) {
        pos = ftell(fp);
    }
    if (pos == 0) {
        fprintf(fp, "%s\n", header);
    }
    return fp;
}

static void usage(const char *prog)
{
    fprintf(
        stderr,
        "usage: %s [-l 44|65|87] [-s 64|40] [-p none|lan|wan50|mobile]\n"
        "          [-M messages] [-K attempts] [-A group_size]\n"
        "          [-F fips_iters] [--seed N] [-T] [-D] [--fips-only]\n"
        "          [--role 0|1 --listen [host:]port | --connect "
        "host:port]\n"
        "          [--state-dir dir | --no-state] [-c rows.csv]\n"
        "          [-S summary.csv]\n",
        prog);
}

int main(int argc, char **argv)
{
    cfg_t cfg;
    const tpc_params_t *p;
    fips_res_t fips;
    party_hdr_t hdr[2];
    party_sig_rec_t *recs[2] = {NULL, NULL};
    double *online_ms_arr = NULL;
    double *durable_ms_arr = NULL;
    double *attempts_arr = NULL;
    double *bytes_sig_arr = NULL;
    char tmp_state_dir[256];
    int created_tmp_dir = 0;
    int single_role = 0;
    int i;
    size_t m;
    int rc = 1;

    memset(&cfg, 0, sizeof(cfg));
    memset(&fips, 0, sizeof(fips));
    memset(hdr, 0, sizeof(hdr));
    cfg.level = TPC_LEVEL_44;
    cfg.sec = 64U;
    cfg.profile = getenv(TPC_NET_PROFILE_ENV);
    if (cfg.profile == NULL || cfg.profile[0] == '\0') {
        cfg.profile = "lan";
    }
    cfg.M = 10U;
    cfg.K = 1U;
    cfg.A = 0U;
    cfg.fips_iters = 0U;
    cfg.seed = 20261204ULL;
    cfg.role = -1;

    for (i = 1; i < argc; i++) {
        if (i + 1 < argc && strcmp(argv[i], "-l") == 0) {
            cfg.level = (tpc_level_t)atoi(argv[++i]);
        } else if (i + 1 < argc && strcmp(argv[i], "-s") == 0) {
            cfg.sec = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "-p") == 0) {
            cfg.profile = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "-M") == 0) {
            cfg.M = (size_t)strtoul(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "-K") == 0) {
            cfg.K = (size_t)strtoul(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "-A") == 0) {
            cfg.A = (size_t)strtoul(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "-F") == 0) {
            cfg.fips_iters = (size_t)strtoul(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "--seed") == 0) {
            cfg.seed = (uint64_t)strtoull(argv[++i], NULL, 10);
        } else if (i + 1 < argc && strcmp(argv[i], "--role") == 0) {
            const char *rs = argv[++i];
            if (strcmp(rs, "0") == 0) {
                cfg.role = 0;
            } else if (strcmp(rs, "1") == 0) {
                cfg.role = 1;
            } else {
                fprintf(stderr,
                        "bench_sign: --role must be 0 or 1 (got '%s')\n",
                        rs);
                return 2;
            }
        } else if (i + 1 < argc && strcmp(argv[i], "--listen") == 0) {
            cfg.listen_spec = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "--connect") == 0) {
            cfg.connect_spec = argv[++i];
        } else if (strcmp(argv[i], "-T") == 0 ||
                   strcmp(argv[i], "--threads") == 0) {
            cfg.use_threads = 1;
        } else if (strcmp(argv[i], "-D") == 0 ||
                   strcmp(argv[i], "--dealer") == 0) {
            cfg.use_dealer = 1;
        } else if (strcmp(argv[i], "--fips-only") == 0) {
            cfg.fips_only = 1;
        } else if (i + 1 < argc && strcmp(argv[i], "--state-dir") == 0) {
            cfg.state_dir = argv[++i];
            cfg.no_state = 0;
        } else if (strcmp(argv[i], "--no-state") == 0) {
            cfg.no_state = 1;
            cfg.state_dir = NULL;
        } else if (i + 1 < argc && strcmp(argv[i], "-c") == 0) {
            cfg.rows_csv = argv[++i];
        } else if (i + 1 < argc && strcmp(argv[i], "-S") == 0) {
            cfg.summary_csv = argv[++i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    p = tpc_params_get(cfg.level);
    if (p == NULL || (cfg.sec != 40U && cfg.sec != 64U) || cfg.M == 0U ||
        cfg.K == 0U || cfg.K > TPC_MAX_REQUEST_ATTEMPTS) {
        usage(argv[0]);
        return 2;
    }
    if (cfg.listen_spec != NULL && cfg.connect_spec != NULL) {
        fprintf(stderr,
                "bench_sign: --listen and --connect are mutually "
                "exclusive\n");
        return 2;
    }
    if (cfg.role >= 0) {
        if (cfg.listen_spec == NULL && cfg.connect_spec == NULL) {
            fprintf(stderr,
                    "bench_sign: --role requires --listen or --connect\n");
            return 2;
        }
        if (cfg.use_threads || cfg.fips_only) {
            fprintf(stderr,
                    "bench_sign: --role cannot be combined with -T or "
                    "--fips-only\n");
            return 2;
        }
        single_role = 1;
    } else if (cfg.listen_spec != NULL || cfg.connect_spec != NULL) {
        fprintf(stderr,
                "bench_sign: --listen / --connect require --role 0|1\n");
        return 2;
    }
    {
        tpc_net_profile_t tmp_prof;
        if (tpc_net_profile_from_name(cfg.profile, &tmp_prof) != 0) {
            fprintf(stderr, "bench_sign: unknown profile '%s'\n",
                    cfg.profile);
            return 2;
        }
    }

    if (!single_role) {
        if (cfg.fips_iters == 0U) {
            cfg.fips_iters = (cfg.M > 100U) ? cfg.M : 100U;
        }
        if (run_fips_baseline(cfg.level, cfg.fips_iters, cfg.seed,
                              &fips) != 0) {
            fprintf(stderr, "bench_sign: FIPS 204 baseline failed\n");
            return 1;
        }
    }

    if (cfg.fips_only) {
        printf(
            "FIPS 204 (%s, mldsa-native, n=%zu, verified=%zu/%zu): "
            "sign median=%.4f ms p95=%.4f ms mean=%.4f ms | "
            "verify median=%.4f ms p95=%.4f ms mean=%.4f ms\n",
            p->name, fips.iters, fips.verified, fips.iters,
            fips.sign_ms.median, fips.sign_ms.p95, fips.sign_ms.mean,
            fips.verify_ms.median, fips.verify_ms.p95,
            fips.verify_ms.mean);
        if (cfg.summary_csv != NULL) {
            const char *shdr =
                "level,iters,verified,sign_ms_median,sign_ms_p95,"
                "sign_ms_mean,verify_ms_median,verify_ms_p95,"
                "verify_ms_mean";
            FILE *sf = open_csv_append_or_new(cfg.summary_csv, shdr);
            if (sf == NULL) {
                return 1;
            }
            fprintf(sf, "%d,%zu,%zu,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f\n",
                    (int)cfg.level, fips.iters, fips.verified,
                    fips.sign_ms.median, fips.sign_ms.p95,
                    fips.sign_ms.mean, fips.verify_ms.median,
                    fips.verify_ms.p95, fips.verify_ms.mean);
            fclose(sf);
        }
        return 0;
    }

    recs[0] = (party_sig_rec_t *)calloc(cfg.M, sizeof(party_sig_rec_t));
    recs[1] = (party_sig_rec_t *)calloc(cfg.M, sizeof(party_sig_rec_t));
    online_ms_arr = (double *)calloc(cfg.M, sizeof(double));
    durable_ms_arr = (double *)calloc(cfg.M, sizeof(double));
    attempts_arr = (double *)calloc(cfg.M, sizeof(double));
    bytes_sig_arr = (double *)calloc(cfg.M, sizeof(double));
    if (recs[0] == NULL || recs[1] == NULL || online_ms_arr == NULL ||
        durable_ms_arr == NULL || attempts_arr == NULL ||
        bytes_sig_arr == NULL) {
        goto cleanup;
    }

    if (!cfg.no_state && cfg.state_dir == NULL) {
        const char *tmp_base = getenv("TMPDIR");
        if (tmp_base == NULL || tmp_base[0] == '\0') {
#ifdef __ANDROID__
            tmp_base = "/data/local/tmp";
#else
            tmp_base = "/tmp";
#endif
        }
        if ((size_t)snprintf(tmp_state_dir, sizeof(tmp_state_dir),
                             "%s/tpc_bench_sign_XXXXXX", tmp_base) >=
                sizeof(tmp_state_dir) ||
            mkdtemp(tmp_state_dir) == NULL) {
            fprintf(stderr, "bench_sign: mkdtemp failed\n");
            goto cleanup;
        }
        cfg.state_dir = tmp_state_dir;
        created_tmp_dir = 1;
    } else if (cfg.state_dir != NULL) {
        if (mkdir(cfg.state_dir, 0700) != 0 && errno != EEXIST) {
            fprintf(stderr, "bench_sign: cannot create state dir '%s'\n",
                    cfg.state_dir);
            goto cleanup;
        }
    }

    if (single_role) {
        if (run_single_role(&cfg, &hdr[cfg.role], recs[cfg.role]) != 0) {
            fprintf(stderr, "bench_sign: role %d run failed\n", cfg.role);
            goto cleanup;
        }
    } else if (cfg.use_threads) {
        if (run_pair_threads(&cfg, hdr, recs) != 0) {
            fprintf(stderr, "bench_sign: threaded pair failed\n");
            goto cleanup;
        }
    } else {
        if (run_pair_procs(&cfg, hdr, recs) != 0) {
            fprintf(stderr, "bench_sign: two-process pair failed\n");
            goto cleanup;
        }
    }

    {
        double off_bytes_per_att = 0.0;
        double off_ms_per_att = 0.0;
        double cot_bits = 0.0;
        double triple_bits = 0.0;
        uint64_t setup_bytes;
        double setup_ms;
        uint64_t keygen_bytes;
        double keygen_ms;
        uint64_t peak_rss_kb;
        uint64_t p0_rss_kb;
        uint64_t p1_rss_kb;
        uint64_t total_attempts = 0ULL;
        uint64_t sum_p0_r1 = 0ULL;
        uint64_t sum_p0_r2 = 0ULL;
        uint64_t sum_p0_r3 = 0ULL;
        uint64_t sum_p1_r1 = 0ULL;
        uint64_t sum_p1_r2 = 0ULL;
        uint64_t sum_p1_r3 = 0ULL;
        size_t verified_cnt = 0U;
        FILE *rcsv = NULL;
        const char *mode_str =
            single_role ? "remote"
                        : (cfg.use_threads ? "threads" : "proc");
        const char *off_str = cfg.use_dealer ? "dealer" : "real";

        if (single_role) {
            const party_hdr_t *h = &hdr[cfg.role];
            setup_bytes = h->setup_bytes + h->setup_recv;
            setup_ms = (double)h->setup_ns / 1e6;
            keygen_bytes = h->keygen_bytes + h->keygen_recv;
            keygen_ms = (double)h->keygen_ns / 1e6;
            peak_rss_kb = h->peak_rss_kb;
            p0_rss_kb = (cfg.role == 0) ? h->peak_rss_kb : 0ULL;
            p1_rss_kb = (cfg.role == 1) ? h->peak_rss_kb : 0ULL;

            if (!cfg.use_dealer && h->prepared_attempts > 0ULL) {
                double att = (double)h->prepared_attempts;
                double total_off_b = 0.0;
                double cot_b = 0.0;
                double cot_n = 0.0;
                int c;
                for (c = 0; c < TPC_OFF_NCAT; c++) {
                    if (c == TPC_OFF_SETUP || c == TPC_OFF_KEY) {
                        continue;
                    }
                    total_off_b +=
                        (double)(h->meters[c].sent + h->meters[c].recv);
                    cot_b += (double)(h->meters[c].cot_sent +
                                      h->meters[c].cot_recv);
                    cot_n += (double)h->meters[c].cots;
                }
                off_bytes_per_att = total_off_b / att;
                off_ms_per_att = (double)h->prep_ns / 1e6 / att;
                if (cot_n > 0.0) {
                    cot_bits = 8.0 * cot_b / cot_n;
                }
                {
                    const tpc_off_meter_t *a = &h->meters[TPC_OFF_TRIPLES];
                    if (a->ands > 0ULL && cot_n > 0.0) {
                        double own = (double)((a->sent - a->cot_sent) +
                                              (a->recv - a->cot_recv));
                        triple_bits =
                            8.0 *
                            (own + (double)a->cots * (cot_b / cot_n)) /
                            (double)a->ands;
                    }
                }
            }
        } else {
            setup_bytes = hdr[0].setup_bytes + hdr[1].setup_bytes;
            setup_ms = (double)(hdr[0].setup_ns > hdr[1].setup_ns
                                    ? hdr[0].setup_ns
                                    : hdr[1].setup_ns) /
                       1e6;
            keygen_bytes = hdr[0].keygen_bytes + hdr[1].keygen_bytes;
            keygen_ms = (double)(hdr[0].keygen_ns > hdr[1].keygen_ns
                                     ? hdr[0].keygen_ns
                                     : hdr[1].keygen_ns) /
                        1e6;
            peak_rss_kb = hdr[0].peak_rss_kb > hdr[1].peak_rss_kb
                              ? hdr[0].peak_rss_kb
                              : hdr[1].peak_rss_kb;
            p0_rss_kb = hdr[0].peak_rss_kb;
            p1_rss_kb = hdr[1].peak_rss_kb;

            if (!cfg.use_dealer && hdr[0].prepared_attempts > 0ULL) {
                double att = (double)hdr[0].prepared_attempts;
                double total_off_b = 0.0;
                double cot_b = 0.0;
                double cot_n = 0.0;
                int c;
                for (c = 0; c < TPC_OFF_NCAT; c++) {
                    if (c == TPC_OFF_SETUP || c == TPC_OFF_KEY) {
                        continue;
                    }
                    total_off_b += (double)(hdr[0].meters[c].sent +
                                            hdr[1].meters[c].sent);
                    cot_b += (double)(hdr[0].meters[c].cot_sent +
                                      hdr[1].meters[c].cot_sent);
                    cot_n += (double)hdr[0].meters[c].cots;
                }
                off_bytes_per_att = total_off_b / att;
                {
                    uint64_t pns = hdr[0].prep_ns > hdr[1].prep_ns
                                       ? hdr[0].prep_ns
                                       : hdr[1].prep_ns;
                    off_ms_per_att = (double)pns / 1e6 / att;
                }
                if (cot_n > 0.0) {
                    cot_bits = 8.0 * cot_b / cot_n;
                }
                {
                    const tpc_off_meter_t *a =
                        &hdr[0].meters[TPC_OFF_TRIPLES];
                    const tpc_off_meter_t *b =
                        &hdr[1].meters[TPC_OFF_TRIPLES];
                    if (a->ands > 0ULL && cot_n > 0.0) {
                        double own = (double)(a->sent - a->cot_sent +
                                              b->sent - b->cot_sent);
                        triple_bits =
                            8.0 *
                            (own + (double)a->cots * (cot_b / cot_n)) /
                            (double)a->ands;
                    }
                }
            }
        }

        if (cfg.rows_csv != NULL) {
            rcsv = fopen(cfg.rows_csv, "w");
            if (rcsv == NULL) {
                fprintf(stderr, "bench_sign: cannot open %s\n",
                        cfg.rows_csv);
                goto cleanup;
            }
            if (single_role) {
                fprintf(rcsv,
                        "kind,level,s,profile,mode,offline_mode,K,sig_idx,"
                        "requests,attempts,rounds,p0_r1_bytes,p0_r2_bytes,"
                        "p0_r3_bytes,p1_r1_bytes,p1_r2_bytes,p1_r3_bytes,"
                        "online_total_bytes,online_ms,"
                        "offline_bytes_per_att,offline_ms_per_att,"
                        "verified,durable_ms,role\n");
            } else {
                fprintf(rcsv,
                        "kind,level,s,profile,mode,offline_mode,K,sig_idx,"
                        "requests,attempts,rounds,p0_r1_bytes,p0_r2_bytes,"
                        "p0_r3_bytes,p1_r1_bytes,p1_r2_bytes,p1_r3_bytes,"
                        "online_total_bytes,online_ms,"
                        "offline_bytes_per_att,offline_ms_per_att,"
                        "verified,durable_ms\n");
            }
        }

        for (m = 0U; m < cfg.M; m++) {
            uint64_t p0_r1;
            uint64_t p0_r2;
            uint64_t p0_r3;
            uint64_t p1_r1;
            uint64_t p1_r2;
            uint64_t p1_r3;
            uint64_t ons;
            uint64_t dns;
            uint32_t sig_idx;
            uint32_t requests;
            uint32_t attempts;
            uint32_t last_rounds;
            double oms;
            double dms;
            uint64_t tot_b;
            int ver_ok;

            if (single_role) {
                const party_sig_rec_t *r = &recs[cfg.role][m];
                sig_idx = r->sig_idx;
                requests = r->requests;
                attempts = r->attempts;
                last_rounds = r->last_rounds;
                ons = r->online_ns;
                dns = r->durable_ns;
                if (cfg.role == 0) {
                    p0_r1 = r->r1_bytes;
                    p0_r2 = r->r2_bytes;
                    p0_r3 = r->r3_bytes;
                    p1_r1 = r->r1_recv;
                    p1_r2 = r->r2_recv;
                    p1_r3 = r->r3_recv;
                } else {
                    p0_r1 = r->r1_recv;
                    p0_r2 = r->r2_recv;
                    p0_r3 = r->r3_recv;
                    p1_r1 = r->r1_bytes;
                    p1_r2 = r->r2_bytes;
                    p1_r3 = r->r3_bytes;
                }
                ver_ok = (r->verified != 0);
            } else {
                const party_sig_rec_t *r0 = &recs[0][m];
                const party_sig_rec_t *r1 = &recs[1][m];
                sig_idx = r0->sig_idx;
                requests = r0->requests;
                attempts = r0->attempts;
                last_rounds = r0->last_rounds;
                ons = r0->online_ns > r1->online_ns ? r0->online_ns
                                                    : r1->online_ns;
                dns = r0->durable_ns > r1->durable_ns ? r0->durable_ns
                                                      : r1->durable_ns;
                p0_r1 = r0->r1_bytes;
                p0_r2 = r0->r2_bytes;
                p0_r3 = r0->r3_bytes;
                p1_r1 = r1->r1_bytes;
                p1_r2 = r1->r2_bytes;
                p1_r3 = r1->r3_bytes;
                ver_ok = (r0->verified && r1->verified &&
                          memcmp(r0->sig_hash, r1->sig_hash, 32U) == 0);
            }

            oms = (double)ons / 1e6;
            dms = (double)dns / 1e6;
            tot_b = p0_r1 + p0_r2 + p0_r3 + p1_r1 + p1_r2 + p1_r3;
            if (!ver_ok) {
                fprintf(
                    stderr,
                    "bench_sign: signature %zu verification mismatch\n",
                    m);
                if (rcsv != NULL) {
                    fclose(rcsv);
                }
                goto cleanup;
            }
            verified_cnt++;
            online_ms_arr[m] = oms;
            durable_ms_arr[m] = dms;
            attempts_arr[m] = (double)attempts;
            bytes_sig_arr[m] = (double)tot_b;
            total_attempts += attempts;
            sum_p0_r1 += p0_r1;
            sum_p0_r2 += p0_r2;
            sum_p0_r3 += p0_r3;
            sum_p1_r1 += p1_r1;
            sum_p1_r2 += p1_r2;
            sum_p1_r3 += p1_r3;

            if (rcsv != NULL) {
                if (single_role) {
                    fprintf(
                        rcsv,
                        "tpc,%d,%u,%s,%s,%s,%zu,%u,%u,%u,%u,%llu,%llu,"
                        "%llu,%llu,%llu,%llu,%llu,%.4f,%.1f,%.3f,%d,%.4f,"
                        "%d\n",
                        (int)cfg.level, cfg.sec, cfg.profile, mode_str,
                        off_str, cfg.K, sig_idx, requests, attempts,
                        last_rounds, (unsigned long long)p0_r1,
                        (unsigned long long)p0_r2,
                        (unsigned long long)p0_r3,
                        (unsigned long long)p1_r1,
                        (unsigned long long)p1_r2,
                        (unsigned long long)p1_r3,
                        (unsigned long long)tot_b, oms, off_bytes_per_att,
                        off_ms_per_att, ver_ok, dms, cfg.role);
                } else {
                    fprintf(rcsv,
                            "tpc,%d,%u,%s,%s,%s,%zu,%u,%u,%u,%u,%llu,%llu,"
                            "%llu,%llu,%llu,%llu,%llu,%.4f,%.1f,%.3f,%d,"
                            "%.4f\n",
                            (int)cfg.level, cfg.sec, cfg.profile, mode_str,
                            off_str, cfg.K, sig_idx, requests, attempts,
                            last_rounds, (unsigned long long)p0_r1,
                            (unsigned long long)p0_r2,
                            (unsigned long long)p0_r3,
                            (unsigned long long)p1_r1,
                            (unsigned long long)p1_r2,
                            (unsigned long long)p1_r3,
                            (unsigned long long)tot_b, oms,
                            off_bytes_per_att, off_ms_per_att, ver_ok,
                            dms);
                }
            }
        }

        /* Emit FIPS 204 single-party baseline row in the per-signature
         * CSV (local pair mode). */
        if (rcsv != NULL) {
            if (!single_role) {
                fprintf(
                    rcsv,
                    "fips204,%d,0,local,single,none,1,0,1,0,0,0,0,0,0,0,0,"
                    "0,%.4f,0.0,%.4f,1,0.0000\n",
                    (int)cfg.level, fips.sign_ms.median,
                    fips.verify_ms.median);
            }
            fclose(rcsv);
        }

        {
            stats_t st_ms = compute_stats(online_ms_arr, cfg.M);
            stats_t st_dur = compute_stats(durable_ms_arr, cfg.M);
            stats_t st_att = compute_stats(attempts_arr, cfg.M);
            stats_t st_b = compute_stats(bytes_sig_arr, cfg.M);
            double d_att = (double)total_attempts;
            double p0_r1_att = (double)sum_p0_r1 / d_att;
            double p0_r2_att = (double)sum_p0_r2 / d_att;
            double p0_r3_att = (double)sum_p0_r3 / d_att;
            double p1_r1_att = (double)sum_p1_r1 / d_att;
            double p1_r2_att = (double)sum_p1_r2 / d_att;
            double p1_r3_att = (double)sum_p1_r3 / d_att;
            size_t pay_r1 = tpc_r1_payload_bytes(p);
            size_t pay_r2 = tpc_r2_payload_bytes(p);
            size_t pay_r3 = tpc_r3_payload_bytes(p);

            if (single_role) {
                printf(
                    "=== %s | s=%u | profile=%s | mode=%s (role=%d) | "
                    "offline=%s | K=%zu | M=%zu | verified=%zu/%zu ===\n",
                    p->name, cfg.sec, cfg.profile, mode_str, cfg.role,
                    off_str, cfg.K, cfg.M, verified_cnt, cfg.M);
            } else {
                printf(
                    "=== %s | s=%u | profile=%s | mode=%s | offline=%s | "
                    "K=%zu | M=%zu | verified=%zu/%zu ===\n",
                    p->name, cfg.sec, cfg.profile, mode_str, off_str,
                    cfg.K, cfg.M, verified_cnt, cfg.M);
            }
            printf(
                "  attempts/sig:  median=%.2f  p95=%.2f  mean=%.2f  "
                "(total=%llu)\n",
                st_att.median, st_att.p95, st_att.mean,
                (unsigned long long)total_attempts);
            printf(
                "  online latency: median=%.3f ms  p95=%.3f ms  "
                "mean=%.3f ms\n",
                st_ms.median, st_ms.p95, st_ms.mean);
            if (cfg.state_dir != NULL) {
                printf(
                    "  durable write:  median=%.4f ms  p95=%.4f ms  "
                    "mean=%.4f ms  (state_dir=%s)\n",
                    st_dur.median, st_dur.p95, st_dur.mean, cfg.state_dir);
            }
            printf(
                "  online bytes/att (payload): R1=%zu  R2=%zu  R3=%zu  "
                "total=%zu B/party\n",
                pay_r1, pay_r2, pay_r3, pay_r1 + pay_r2 + pay_r3);
            printf(
                "  online bytes/att (framed):  P0=(%.1f, %.1f, %.1f)  "
                "P1=(%.1f, %.1f, %.1f)\n",
                p0_r1_att, p0_r2_att, p0_r3_att, p1_r1_att, p1_r2_att,
                p1_r3_att);
            printf(
                "  online bytes/sig (2-party): median=%.0f  p95=%.0f  "
                "mean=%.0f\n",
                st_b.median, st_b.p95, st_b.mean);
            if (!cfg.use_dealer) {
                printf(
                    "  offline amortised: %.0f B/att (%.3f MB/att)  "
                    "%.1f ms/att  COT=%.3f b/COT  triple=%.1f b/AND\n",
                    off_bytes_per_att, off_bytes_per_att / 1e6,
                    off_ms_per_att, cot_bits, triple_bits);
                printf(
                    "  one-time setup: %llu B (%.1f ms) | "
                    "keygen: %llu B (%.1f ms) | peak RSS: %llu KB\n",
                    (unsigned long long)setup_bytes, setup_ms,
                    (unsigned long long)keygen_bytes, keygen_ms,
                    (unsigned long long)peak_rss_kb);
            }
            if (!single_role) {
                printf(
                    "  FIPS 204 single-party (%zu iters): "
                    "sign median=%.4f ms p95=%.4f ms mean=%.4f ms | "
                    "verify median=%.4f ms\n",
                    fips.iters, fips.sign_ms.median, fips.sign_ms.p95,
                    fips.sign_ms.mean, fips.verify_ms.median);
            }

            if (cfg.summary_csv != NULL) {
                const char *shdr =
                    single_role
                        ? "kind,level,s,profile,mode,offline_mode,K,M,"
                          "verified_count,attempts_mean,attempts_median,"
                          "attempts_p95,online_ms_median,online_ms_p95,"
                          "online_ms_mean,verify_ms_median,verify_ms_p95,"
                          "verify_ms_mean,p0_r1_per_att,p0_r2_per_att,"
                          "p0_r3_per_att,p1_r1_per_att,p1_r2_per_att,"
                          "p1_r3_per_att,online_bytes_per_sig_mean,"
                          "online_bytes_per_sig_median,"
                          "online_bytes_per_sig_p95,"
                          "offline_bytes_per_att,offline_ms_per_att,"
                          "cot_bits,triple_bits,keygen_bytes,keygen_ms,"
                          "setup_bytes,setup_ms,peak_rss_kb,"
                          "durable_ms_median,durable_ms_p95,"
                          "durable_ms_mean,p0_peak_rss_kb,p1_peak_rss_kb,"
                          "role"
                        : "kind,level,s,profile,mode,offline_mode,K,M,"
                          "verified_count,attempts_mean,attempts_median,"
                          "attempts_p95,online_ms_median,online_ms_p95,"
                          "online_ms_mean,verify_ms_median,verify_ms_p95,"
                          "verify_ms_mean,p0_r1_per_att,p0_r2_per_att,"
                          "p0_r3_per_att,p1_r1_per_att,p1_r2_per_att,"
                          "p1_r3_per_att,online_bytes_per_sig_mean,"
                          "online_bytes_per_sig_median,"
                          "online_bytes_per_sig_p95,"
                          "offline_bytes_per_att,offline_ms_per_att,"
                          "cot_bits,triple_bits,keygen_bytes,keygen_ms,"
                          "setup_bytes,setup_ms,peak_rss_kb,"
                          "durable_ms_median,durable_ms_p95,"
                          "durable_ms_mean,p0_peak_rss_kb,p1_peak_rss_kb";
                FILE *sf = open_csv_append_or_new(cfg.summary_csv, shdr);
                if (sf == NULL) {
                    goto cleanup;
                }
                if (single_role) {
                    fprintf(
                        sf,
                        "tpc,%d,%u,%s,%s,%s,%zu,%zu,%zu,%.4f,%.4f,%.4f,"
                        "%.4f,%.4f,%.4f,0.0,0.0,0.0,%.1f,%.1f,%.1f,%.1f,"
                        "%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.3f,%.4f,%.2f,"
                        "%llu,%.2f,%llu,%.2f,%llu,%.4f,%.4f,%.4f,%llu,"
                        "%llu,%d\n",
                        (int)cfg.level, cfg.sec, cfg.profile, mode_str,
                        off_str, cfg.K, cfg.M, verified_cnt, st_att.mean,
                        st_att.median, st_att.p95, st_ms.median, st_ms.p95,
                        st_ms.mean, p0_r1_att, p0_r2_att, p0_r3_att,
                        p1_r1_att, p1_r2_att, p1_r3_att, st_b.mean,
                        st_b.median, st_b.p95, off_bytes_per_att,
                        off_ms_per_att, cot_bits, triple_bits,
                        (unsigned long long)keygen_bytes, keygen_ms,
                        (unsigned long long)setup_bytes, setup_ms,
                        (unsigned long long)peak_rss_kb, st_dur.median,
                        st_dur.p95, st_dur.mean,
                        (unsigned long long)p0_rss_kb,
                        (unsigned long long)p1_rss_kb, cfg.role);
                } else {
                    fprintf(
                        sf,
                        "tpc,%d,%u,%s,%s,%s,%zu,%zu,%zu,%.4f,%.4f,%.4f,"
                        "%.4f,%.4f,%.4f,0.0,0.0,0.0,%.1f,%.1f,%.1f,%.1f,"
                        "%.1f,%.1f,%.1f,%.1f,%.1f,%.1f,%.3f,%.4f,%.2f,"
                        "%llu,%.2f,%llu,%.2f,%llu,%.4f,%.4f,%.4f,%llu,"
                        "%llu\n",
                        (int)cfg.level, cfg.sec, cfg.profile, mode_str,
                        off_str, cfg.K, cfg.M, verified_cnt, st_att.mean,
                        st_att.median, st_att.p95, st_ms.median, st_ms.p95,
                        st_ms.mean, p0_r1_att, p0_r2_att, p0_r3_att,
                        p1_r1_att, p1_r2_att, p1_r3_att, st_b.mean,
                        st_b.median, st_b.p95, off_bytes_per_att,
                        off_ms_per_att, cot_bits, triple_bits,
                        (unsigned long long)keygen_bytes, keygen_ms,
                        (unsigned long long)setup_bytes, setup_ms,
                        (unsigned long long)peak_rss_kb, st_dur.median,
                        st_dur.p95, st_dur.mean,
                        (unsigned long long)p0_rss_kb,
                        (unsigned long long)p1_rss_kb);
                    fprintf(
                        sf,
                        "fips204,%d,0,local,single,none,1,%zu,%zu,0.0,0.0,"
                        "0.0,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,0.0,0.0,0.0,"
                        "0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0,0.0,0,"
                        "0.0,0,0.0,0.0,0.0,0,0\n",
                        (int)cfg.level, fips.iters, fips.verified,
                        fips.sign_ms.median, fips.sign_ms.p95,
                        fips.sign_ms.mean, fips.verify_ms.median,
                        fips.verify_ms.p95, fips.verify_ms.mean);
                }
                fclose(sf);
            }
        }
        rc = 0;
    }

cleanup:
    if (created_tmp_dir) {
        char sp[512];
        if (single_role) {
            snprintf(sp, sizeof(sp), "%s/p%d.state", tmp_state_dir,
                     cfg.role);
            (void)unlink(sp);
        } else {
            snprintf(sp, sizeof(sp), "%s/p0.state", tmp_state_dir);
            (void)unlink(sp);
            snprintf(sp, sizeof(sp), "%s/p1.state", tmp_state_dir);
            (void)unlink(sp);
        }
        (void)rmdir(tmp_state_dir);
    }
    free(recs[0]);
    free(recs[1]);
    free(online_ms_arr);
    free(durable_ms_arr);
    free(attempts_arr);
    free(bytes_sig_arr);
    return rc;
}
