/*
 * Online signing benchmark: two parties in two threads of one process,
 * connected by pipes or by TCP over the loopback interface. Attempts are
 * prepared by the trusted dealer before each request; dealer time is not
 * part of the online figures.
 *
 * Reported per level:
 *   - online time per attempt (mean wall time of a request with K = 1) and
 *     per signature (total online time / signatures);
 *   - bytes sent per party per attempt (payload, and framed) and per
 *     signature, measured on the transport.
 *
 * Usage: bench_online [-l 44|65|87|all] [-n signatures] [-K attempts]
 *                     [-t pipe|tcp] [-c csv_file]
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dealer.h"
#include "fips204.h"
#include "runner.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif
#include "tpc.h"

static tpc_pair_req_t g_req;

static int open_transport(const char *kind, tpc_net_t *n0, tpc_net_t *n1)
{
    int lfd;
    uint16_t port;
    if (strcmp(kind, "pipe") == 0) {
        return tpc_net_loopback_pair(n0, n1);
    }
    if (tpc_net_tcp_listen("127.0.0.1", 0U, &lfd, &port) != 0) {
        return -1;
    }
    if (tpc_net_tcp_connect(n1, "127.0.0.1", port, 1U, 0U) != 0 ||
        tpc_net_tcp_accept(n0, lfd, 0U) != 0) {
        close(lfd);
        return -1;
    }
    close(lfd);
    return 0;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int bench_level(tpc_level_t lv, size_t nsig, size_t K,
                       const char *transport, int no_state, FILE *csv)
{
    const tpc_params_t *p = tpc_params_get(lv);
    tpc_party_t *P0 = tpc_party_new(p, 0U);
    tpc_party_t *P1 = tpc_party_new(p, 1U);
    tpc_dealer_t *d;
    tpc_net_t n0;
    tpc_net_t n1;
    char state_dir[] = "/tmp/tpc_bench_online_XXXXXX";
    char path0[512];
    char path1[512];
    int created_dir = 0;
    uint8_t seed[32];
    uint8_t kseed[32];
    size_t signed_cnt = 0U;
    size_t attempts = 0U;
    size_t requests = 0U;
    size_t cap = 64U;
    uint64_t *req_ns = (uint64_t *)malloc(cap * sizeof(uint64_t));
    uint64_t online_ns = 0U;
    uint64_t dealer_ns = 0U;
    uint64_t bytes0 = 0U;
    size_t payload = tpc_r1_payload_bytes(p) + tpc_r2_payload_bytes(p) +
                     tpc_r3_payload_bytes(p);
    size_t i;

    if (P0 == NULL || P1 == NULL || req_ns == NULL) {
        return -1;
    }
    if (no_state) {
#ifdef TPC_TESTING
        tpc_test_party_allow_no_state(P0, 1);
        tpc_test_party_allow_no_state(P1, 1);
#else
        fprintf(stderr, "bench_online: -N requires a TPC_TESTING build\n");
        return -1;
#endif
    } else {
        if (mkdtemp(state_dir) == NULL) {
            fprintf(stderr, "mkdtemp failed\n");
            return -1;
        }
        created_dir = 1;
        snprintf(path0, sizeof(path0), "%s/p0.state", state_dir);
        snprintf(path1, sizeof(path1), "%s/p1.state", state_dir);
        if (tpc_party_set_state_file(P0, path0) != 0 ||
            tpc_party_set_state_file(P1, path1) != 0) {
            fprintf(stderr, "state file attach failed\n");
            (void)unlink(path0);
            (void)unlink(path1);
            (void)rmdir(state_dir);
            return -1;
        }
    }
    for (i = 0U; i < 32U; i++) {
        seed[i] = (uint8_t)(0x10U + i);
        kseed[i] = (uint8_t)(0x20U + i);
    }
    d = tpc_dealer_new(p, seed);
    if (d == NULL || tpc_dealer_keygen(d, P0, P1, kseed, NULL) != 0 ||
        open_transport(transport, &n0, &n1) != 0) {
        fprintf(stderr, "setup failed\n");
        return -1;
    }

    while (signed_cnt < nsig) {
        uint32_t atts[TPC_MAX_REQUEST_ATTEMPTS];
        uint8_t msg[32];
        uint64_t t0 = tpc_net_now_ns();
        uint64_t rn;
        size_t k;
        for (k = 0U; k < K; k++) {
            if (tpc_dealer_prepare(d, P0, P1, &atts[k], NULL) != 0) {
                fprintf(stderr, "dealer failed\n");
                return -1;
            }
        }
        dealer_ns += tpc_net_now_ns() - t0;
        memset(msg, (int)(requests & 0xFFU), sizeof(msg));
        memset(&g_req, 0, sizeof(g_req));
        g_req.P[0] = P0;
        g_req.P[1] = P1;
        g_req.net[0] = &n0;
        g_req.net[1] = &n1;
        g_req.msg = msg;
        g_req.msglen = sizeof(msg);
        g_req.atts[0] = atts;
        g_req.atts[1] = atts;
        g_req.K = K;
        tpc_net_reset_stats(&n0);
        if (tpc_pair_sign(&g_req) != 0 || g_req.rc[0] != g_req.rc[1] ||
            (g_req.rc[0] != TPC_SIGNED && g_req.rc[0] != TPC_REJECTED)) {
            fprintf(stderr, "request failed\n");
            return -1;
        }
        rn = (g_req.ns[0] > g_req.ns[1]) ? g_req.ns[0] : g_req.ns[1];
        if (requests == cap) {
            cap *= 2U;
            req_ns = (uint64_t *)realloc(req_ns, cap * sizeof(uint64_t));
            if (req_ns == NULL) {
                return -1;
            }
        }
        req_ns[requests++] = rn;
        online_ns += rn;
        attempts += K;
        bytes0 += n0.total_bytes_sent;
        if (g_req.rc[0] == TPC_SIGNED) {
            if (!tpc_fips_verify(p, g_req.sig[0], msg, sizeof(msg), NULL,
                                 0U, P0->pk)) {
                fprintf(stderr, "signature does not verify\n");
                return -1;
            }
            signed_cnt++;
        }
    }
    qsort(req_ns, requests, sizeof(uint64_t), cmp_u64);
    {
        double ms_req = (double)online_ns / 1e6 / (double)requests;
        double ms_med = (double)req_ns[requests / 2U] / 1e6;
        double ms_sig = (double)online_ns / 1e6 / (double)signed_cnt;
        double b_att = (double)bytes0 / (double)attempts;
        double b_sig = (double)bytes0 / (double)signed_cnt;
        printf(
            "%s  transport=%s K=%zu  signatures=%zu requests=%zu "
            "attempts=%zu (%.2f per signature)\n",
            p->name, transport, K, signed_cnt, requests, attempts,
            (double)attempts / (double)signed_cnt);
        printf(
            "  online time: %.3f ms per request (median %.3f), %.3f ms "
            "per attempt, %.3f ms per signature\n",
            ms_req, ms_med, ms_req / (double)K, ms_sig);
        printf(
            "  bytes per party: payload %zu per attempt; measured %.1f "
            "per attempt (framed), %.1f per signature; rounds=3\n",
            payload, b_att, b_sig);
        printf("  dealer (not online): %.2f ms per attempt\n",
               (double)dealer_ns / 1e6 / (double)attempts);
        if (csv != NULL) {
            fprintf(
                csv, "%d,%s,%zu,%zu,%zu,%.4f,%.4f,%.4f,%zu,%.1f,%.1f\n",
                (int)lv, transport, K, signed_cnt, attempts,
                ms_req / (double)K, ms_med, ms_sig, payload, b_att, b_sig);
        }
    }
    free(req_ns);
    tpc_net_close(&n0);
    tpc_net_close(&n1);
    tpc_dealer_free(d);
    tpc_party_free(P0);
    tpc_party_free(P1);
    if (created_dir) {
        (void)unlink(path0);
        (void)unlink(path1);
        (void)rmdir(state_dir);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *level = "all";
    const char *transport = "pipe";
    const char *csv_path = NULL;
    size_t nsig = 100U;
    size_t K = 1U;
    int no_state = 0;
    FILE *csv = NULL;
    int opt;
    int rc = 0;

    while ((opt = getopt(argc, argv, "l:n:K:t:c:Nh")) != -1) {
        switch (opt) {
            case 'l':
                level = optarg;
                break;
            case 'n':
                nsig = (size_t)strtoul(optarg, NULL, 10);
                break;
            case 'K':
                K = (size_t)strtoul(optarg, NULL, 10);
                break;
            case 't':
                transport = optarg;
                break;
            case 'c':
                csv_path = optarg;
                break;
            case 'N':
                no_state = 1;
                break;
            default:
                fprintf(stderr,
                        "usage: %s [-l 44|65|87|all] [-n signatures] "
                        "[-K attempts] [-t pipe|tcp] [-c csv] [-N]\n",
                        argv[0]);
                return 2;
        }
    }
    if (nsig == 0U || K == 0U || K > TPC_MAX_REQUEST_ATTEMPTS ||
        (strcmp(transport, "pipe") != 0 &&
         strcmp(transport, "tcp") != 0)) {
        fprintf(stderr, "invalid arguments\n");
        return 2;
    }
    if (csv_path != NULL) {
        csv = fopen(csv_path, "w");
        if (csv == NULL) {
            return 1;
        }
        fprintf(csv,
                "level,transport,K,signatures,attempts,ms_per_attempt,"
                "ms_median_request,ms_per_signature,payload_bytes_per_"
                "attempt,bytes_per_attempt,bytes_per_signature\n");
    }
    if (strcmp(level, "44") == 0 || strcmp(level, "all") == 0) {
        rc |= bench_level(TPC_LEVEL_44, nsig, K, transport, no_state, csv);
    }
    if (strcmp(level, "65") == 0 || strcmp(level, "all") == 0) {
        rc |= bench_level(TPC_LEVEL_65, nsig, K, transport, no_state, csv);
    }
    if (strcmp(level, "87") == 0 || strcmp(level, "all") == 0) {
        rc |= bench_level(TPC_LEVEL_87, nsig, K, transport, no_state, csv);
    }
    if (csv != NULL) {
        fclose(csv);
    }
    return rc == 0 ? 0 : 1;
}
