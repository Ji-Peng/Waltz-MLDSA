/*
 * Microbenchmark for the hot SIMD and assembly kernels on L1-resident
 * data.
 *
 * Uses serialized rdtsc on x86-64 (cycles/element) and cntvct_el0 /
 * clock_gettime on AArch64. Reports the median over many runs after
 * warm-up.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bool/tinyot.h"
#include "fips204.h"
#include "offline/gf.h"
#include "offline/internal.h"
#include "params.h"

/* Exposed via TPC_SIMD_TEST_HARNESS from gmw.c and table.c. */
extern void tpc_test_gmw_xor_bytes(uint8_t *dst, const uint8_t *a,
                                   const uint8_t *b, size_t n);
extern void tpc_test_gmw_xor_bytes_const(uint8_t *dst, const uint8_t *a,
                                         const uint8_t *b, uint8_t cval,
                                         size_t n);
extern void tpc_test_gmw_xor_gf128(tpc_gf128_t *dst, const tpc_gf128_t *a,
                                   const tpc_gf128_t *b, size_t n);
extern void tpc_test_gmw_xor_gf128_const(tpc_gf128_t *dst,
                                         const tpc_gf128_t *a,
                                         const tpc_gf128_t *b,
                                         tpc_gf128_t cval, size_t n);
extern void tpc_test_gmw_eval_and_p0(
    uint8_t *out_bit, tpc_gf128_t *out_mac, tpc_gf128_t *out_key,
    const uint8_t *d_open, const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n);
extern void tpc_test_gmw_eval_and_p1(
    uint8_t *out_bit, tpc_gf128_t *out_mac, tpc_gf128_t *out_key,
    const uint8_t *d_open, const uint8_t *e_open, const uint8_t *ta_bit,
    const tpc_gf128_t *ta_mac, const tpc_gf128_t *ta_key,
    const uint8_t *tb_bit, const tpc_gf128_t *tb_mac,
    const tpc_gf128_t *tb_key, const uint8_t *tc_bit,
    const tpc_gf128_t *tc_mac, const tpc_gf128_t *tc_key, size_t n,
    tpc_gf128_t delta);
extern void tpc_test_tbl_row_checks_dot_all(
    const tpc_off_t *o, size_t M, unsigned int l, const tpc_gf_t chi[32],
    const tpc_gf_t *sc, const tpc_abits_t *rows, tpc_gf_t *S, tpc_gf_t *Y,
    tpc_gf_t *qpad);

#define BENCH_RUNS 101U
#define BENCH_WARMUP 15U

static volatile uint64_t g_sink = 0ULL;

static uint64_t g_rng = 0x243F6A8885A308D3ULL;

static uint64_t next_u64(void)
{
    uint64_t z;
    g_rng += 0x9E3779B97F4A7C15ULL;
    z = g_rng;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static tpc_gf_t rand_gf128(void)
{
    tpc_gf_t r;
    r.lo = next_u64();
    r.hi = next_u64();
    return r;
}

static tpc_gf_t rand_f68(void)
{
    tpc_gf_t r;
    r.lo = next_u64();
    r.hi = next_u64() & TPC_F68_HI_MASK;
    return r;
}

#if defined(__x86_64__)
static inline uint64_t bench_now(void)
{
    uint32_t lo;
    uint32_t hi;
    __asm__ __volatile__(
        "lfence\n\t"
        "rdtsc\n\t"
        "lfence"
        : "=a"(lo), "=d"(hi)
        :
        : "memory");
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static const char *bench_unit(void)
{
    return "cyc";
}
#else
static inline uint64_t bench_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static const char *bench_unit(void)
{
    return "ns";
}
#endif

static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    if (va < vb) {
        return -1;
    }
    if (va > vb) {
        return 1;
    }
    return 0;
}

static double median_per_elem(uint64_t *samples, size_t nruns,
                              double total_elems)
{
    qsort(samples, nruns, sizeof(uint64_t), cmp_u64);
    return (double)samples[nruns / 2U] / total_elems;
}

/* -------------------------------------------------------------------------
 * Kernel 1: GF(2^128) mul, mul_add, Horner
 * -------------------------------------------------------------------------
 */

static void bench_gf128(void)
{
    enum { N_BATCH = 256, N_HORNER_SM = 256, N_HORNER_LG = 1024 };
    _Alignas(64) static tpc_gf_t a[N_BATCH];
    _Alignas(64) static tpc_gf_t b[N_BATCH];
    _Alignas(64) static tpc_gf_t c[N_BATCH];
    _Alignas(64) static tpc_gf_t d[N_BATCH];
    _Alignas(64) static tpc_gf_t out[N_BATCH];
    _Alignas(64) static tpc_gf_t hv[N_HORNER_LG];
    tpc_gf_t r = rand_gf128();
    uint64_t samples[BENCH_RUNS];
    size_t i;
    size_t run;
    size_t rep;

    for (i = 0U; i < N_BATCH; i++) {
        a[i] = rand_gf128();
        b[i] = rand_gf128();
        c[i] = rand_gf128();
        d[i] = rand_gf128();
    }
    for (i = 0U; i < N_HORNER_LG; i++) {
        hv[i] = rand_gf128();
    }

    /* 1a. GF(2^128) mul batch (256 independent muls x 16 reps) */
    for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
        uint64_t t0 = bench_now();
        for (rep = 0U; rep < 16U; rep++) {
            tpc_f128_mul_batch(out, a, b, N_BATCH);
            __asm__ __volatile__("" : : "r"(out) : "memory");
        }
        uint64_t t1 = bench_now();
        if (run >= BENCH_WARMUP) {
            samples[run - BENCH_WARMUP] = t1 - t0;
        }
    }
    g_sink ^= out[0].lo ^ out[N_BATCH - 1].hi;
    printf("gf128_mul_batch   (n=256):    %7.2f %s/elem\n",
           median_per_elem(samples, BENCH_RUNS, 16.0 * (double)N_BATCH),
           bench_unit());

    /* 1b. GF(2^128) mul_add batch (256 independent mul_adds x 16 reps) */
    for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
        uint64_t t0 = bench_now();
        for (rep = 0U; rep < 16U; rep++) {
            tpc_f128_mul_add_batch(out, a, b, c, d, N_BATCH);
            __asm__ __volatile__("" : : "r"(out) : "memory");
        }
        uint64_t t1 = bench_now();
        if (run >= BENCH_WARMUP) {
            samples[run - BENCH_WARMUP] = t1 - t0;
        }
    }
    g_sink ^= out[0].lo ^ out[N_BATCH - 1].hi;
    printf("gf128_mul_add_b   (n=256):    %7.2f %s/elem\n",
           median_per_elem(samples, BENCH_RUNS, 16.0 * (double)N_BATCH),
           bench_unit());

    /* 1c. GF(2^128) Horner (n=256, 4 KiB L1-resident) */
    for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
        tpc_gf_t acc = {0ULL, 0ULL};
        uint64_t t0 = bench_now();
        for (rep = 0U; rep < 32U; rep++) {
            tpc_gf_t v = tpc_f128_horner(hv, N_HORNER_SM, r);
            acc.lo ^= v.lo;
            acc.hi ^= v.hi;
        }
        uint64_t t1 = bench_now();
        g_sink ^= acc.lo ^ acc.hi;
        if (run >= BENCH_WARMUP) {
            samples[run - BENCH_WARMUP] = t1 - t0;
        }
    }
    printf(
        "gf128_horner      (n=256):    %7.2f %s/elem\n",
        median_per_elem(samples, BENCH_RUNS, 32.0 * (double)N_HORNER_SM),
        bench_unit());

    /* 1d. GF(2^128) Horner (n=1024, 16 KiB L1-resident) */
    for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
        tpc_gf_t acc = {0ULL, 0ULL};
        uint64_t t0 = bench_now();
        for (rep = 0U; rep < 16U; rep++) {
            tpc_gf_t v = tpc_f128_horner(hv, N_HORNER_LG, r);
            acc.lo ^= v.lo;
            acc.hi ^= v.hi;
        }
        uint64_t t1 = bench_now();
        g_sink ^= acc.lo ^ acc.hi;
        if (run >= BENCH_WARMUP) {
            samples[run - BENCH_WARMUP] = t1 - t0;
        }
    }
    printf(
        "gf128_horner      (n=1024):   %7.2f %s/elem\n",
        median_per_elem(samples, BENCH_RUNS, 16.0 * (double)N_HORNER_LG),
        bench_unit());
}

/* -------------------------------------------------------------------------
 * Kernel 2: F68 mul_acc and table row-check dot product
 * -------------------------------------------------------------------------
 */

static void bench_f68_row_checks(void)
{
    enum { M_ROWS = 16, MAX_L = 32, N_ACC = 64 };
    _Alignas(64) static tpc_gf_t a68[N_ACC];
    _Alignas(64) static tpc_gf_t b68[N_ACC];
    _Alignas(64) static tpc_gf_t chi[MAX_L];
    _Alignas(64) static tpc_gf_t sc[M_ROWS * MAX_L];
    _Alignas(64) static tpc_gf_t S[M_ROWS];
    _Alignas(64) static tpc_gf_t Y[M_ROWS];
    _Alignas(64) static tpc_gf_t qpad[M_ROWS];
    static const unsigned int ls[2] = {16U, 32U};
    tpc_off_t o;
    tpc_abits_t rows;
    uint64_t samples[BENCH_RUNS];
    size_t i;
    size_t run;
    size_t rep;
    size_t li;

    for (i = 0U; i < N_ACC; i++) {
        a68[i] = rand_f68();
        b68[i] = rand_f68();
    }
    for (i = 0U; i < MAX_L; i++) {
        chi[i] = rand_f68();
    }
    for (i = 0U; i < M_ROWS * MAX_L; i++) {
        sc[i] = rand_gf128();
    }
    for (i = 0U; i < M_ROWS; i++) {
        qpad[i] = rand_f68();
    }

    /* 2a. tpc_f68_mul_acc_batch (64 terms x 64 reps) */
    for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
        tpc_gf_t tot = {0ULL, 0ULL};
        uint64_t t0 = bench_now();
        for (rep = 0U; rep < 64U; rep++) {
            tpc_f68_acc_t acc;
            tpc_gf_t red;
            tpc_f68_acc_zero(&acc);
            tpc_f68_mul_acc_batch(&acc, a68, b68, N_ACC);
            red = tpc_f68_reduce(&acc);
            tot.lo ^= red.lo;
            tot.hi ^= red.hi;
        }
        uint64_t t1 = bench_now();
        g_sink ^= tot.lo ^ tot.hi;
        if (run >= BENCH_WARMUP) {
            samples[run - BENCH_WARMUP] = t1 - t0;
        }
    }
    printf("f68_mul_acc_b     (n=64):     %7.2f %s/elem\n",
           median_per_elem(samples, BENCH_RUNS, 64.0 * (double)N_ACC),
           bench_unit());

    /* 2b. row_checks_dot_all for l=16 (ML-DSA-44/87) and l=32 (ML-DSA-65)
     */
    memset(&o, 0, sizeof(o));
    o.delta = rand_gf128();
    o.delta.lo |= 1ULL;
    if (tpc_abits_alloc(&rows, M_ROWS + M_ROWS * MAX_L) != 0) {
        fprintf(stderr, "alloc failed\n");
        exit(1);
    }
    for (i = 0U; i < rows.n; i++) {
        rows.bit[i] = (uint8_t)(next_u64() & 1U);
        rows.mac[i].w[0] = next_u64();
        rows.mac[i].w[1] = next_u64();
        rows.key[i].w[0] = next_u64();
        rows.key[i].w[1] = next_u64();
    }

    for (li = 0U; li < 2U; li++) {
        const unsigned int l = ls[li];
        for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
            uint64_t t0 = bench_now();
            for (rep = 0U; rep < 32U; rep++) {
                tpc_test_tbl_row_checks_dot_all(&o, M_ROWS, l, chi, sc,
                                                &rows, S, Y, qpad);
                __asm__ __volatile__("" : : "r"(S), "r"(Y) : "memory");
            }
            uint64_t t1 = bench_now();
            if (run >= BENCH_WARMUP) {
                samples[run - BENCH_WARMUP] = t1 - t0;
            }
        }
        g_sink ^= S[0].lo ^ Y[M_ROWS - 1].hi ^ qpad[0].lo;
        printf("f68_row_dot       (M=16,l=%2u):%7.2f %s/col\n", l,
               median_per_elem(samples, BENCH_RUNS,
                               32.0 * (double)(M_ROWS * l)),
               bench_unit());
    }
    tpc_abits_release(&rows);
}

/* -------------------------------------------------------------------------
 * Kernel 3: Sparse challenge product tpc_chal_mul_acc_u16
 * -------------------------------------------------------------------------
 */

static void bench_chal_mul(void)
{
    _Alignas(64) static uint16_t acc[TPC_N * TPC_GR_DEG];
    _Alignas(64) static uint16_t in[TPC_N * TPC_GR_DEG];
    static const tpc_level_t levels[2] = {TPC_LEVEL_44, TPC_LEVEL_87};
    static const size_t widths[2] = {1U, TPC_GR_DEG};
    uint64_t samples[BENCH_RUNS];
    size_t li;
    size_t wi;
    size_t i;
    size_t run;
    size_t rep;

    for (i = 0U; i < TPC_N * TPC_GR_DEG; i++) {
        acc[i] = (uint16_t)next_u64();
        in[i] = (uint16_t)next_u64();
    }

    for (li = 0U; li < 2U; li++) {
        const tpc_params_t *p = tpc_params_get(levels[li]);
        uint8_t ctilde[TPC_MAX_CTILDE_BYTES];
        tpc_chal_t c;
        for (i = 0U; i < sizeof(ctilde); i++) {
            ctilde[i] = (uint8_t)(li * 31U + i * 13U + 7U);
        }
        tpc_fips_sample_in_ball(&c, p, ctilde);
        for (wi = 0U; wi < 2U; wi++) {
            const size_t w = widths[wi];
            const size_t tot = TPC_N * w;
            const size_t reps = (w == 1U) ? 64U : 16U;
            for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
                uint64_t t0 = bench_now();
                for (rep = 0U; rep < reps; rep++) {
                    tpc_chal_mul_acc_u16(acc, &c, in, w, 1);
                    __asm__ __volatile__("" : : "r"(acc) : "memory");
                }
                uint64_t t1 = bench_now();
                if (run >= BENCH_WARMUP) {
                    samples[run - BENCH_WARMUP] = t1 - t0;
                }
            }
            g_sink ^= acc[0] ^ acc[tot - 1U];
            printf(
                "chal_mul_acc_u16  (tau=%2zu,w=%zu):%6.2f %s/u16  "
                "(%.3f %s/mac)\n",
                c.w, w,
                median_per_elem(samples, BENCH_RUNS,
                                (double)reps * (double)tot),
                bench_unit(),
                median_per_elem(samples, BENCH_RUNS,
                                (double)reps * (double)tot * (double)c.w),
                bench_unit());
        }
    }
}

/* -------------------------------------------------------------------------
 * Kernel 4: GMW AND-gate evaluation and bulk XOR
 * -------------------------------------------------------------------------
 */

static void bench_gmw(void)
{
    enum { MAX_N = 1024 };
    _Alignas(64) static uint8_t d_open[MAX_N];
    _Alignas(64) static uint8_t e_open[MAX_N];
    _Alignas(64) static uint8_t ta_b[MAX_N];
    _Alignas(64) static uint8_t tb_b[MAX_N];
    _Alignas(64) static uint8_t tc_b[MAX_N];
    _Alignas(64) static uint8_t out_b[MAX_N];
    _Alignas(64) static tpc_gf128_t ta_m[MAX_N];
    _Alignas(64) static tpc_gf128_t tb_m[MAX_N];
    _Alignas(64) static tpc_gf128_t tc_m[MAX_N];
    _Alignas(64) static tpc_gf128_t ta_k[MAX_N];
    _Alignas(64) static tpc_gf128_t tb_k[MAX_N];
    _Alignas(64) static tpc_gf128_t tc_k[MAX_N];
    _Alignas(64) static tpc_gf128_t out_m[MAX_N];
    _Alignas(64) static tpc_gf128_t out_k[MAX_N];
    tpc_gf128_t delta;
    tpc_gf128_t cval;
    static const size_t xor_lens[2] = {64U, 256U};
    uint64_t samples[BENCH_RUNS];
    size_t i;
    size_t li;
    size_t run;
    size_t rep;

    delta.w[0] = next_u64() | 1ULL;
    delta.w[1] = next_u64();
    cval.w[0] = next_u64();
    cval.w[1] = next_u64();
    for (i = 0U; i < MAX_N; i++) {
        d_open[i] = (uint8_t)(next_u64() & 1U);
        e_open[i] = (uint8_t)(next_u64() & 1U);
        ta_b[i] = (uint8_t)(next_u64() & 1U);
        tb_b[i] = (uint8_t)(next_u64() & 1U);
        tc_b[i] = (uint8_t)(next_u64() & 1U);
        ta_m[i].w[0] = next_u64();
        ta_m[i].w[1] = next_u64();
        tb_m[i].w[0] = next_u64();
        tb_m[i].w[1] = next_u64();
        tc_m[i].w[0] = next_u64();
        tc_m[i].w[1] = next_u64();
        ta_k[i].w[0] = next_u64();
        ta_k[i].w[1] = next_u64();
        tb_k[i].w[0] = next_u64();
        tb_k[i].w[1] = next_u64();
        tc_k[i].w[0] = next_u64();
        tc_k[i].w[1] = next_u64();
    }

    for (li = 0U; li < 2U; li++) {
        const size_t n = xor_lens[li];
        const size_t reps = (n == 64U) ? 256U : 64U;

        for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
            uint64_t t0 = bench_now();
            for (rep = 0U; rep < reps; rep++) {
                tpc_test_gmw_xor_bytes(out_b, ta_b, tb_b, n);
                __asm__ __volatile__("" : : "r"(out_b) : "memory");
            }
            uint64_t t1 = bench_now();
            if (run >= BENCH_WARMUP) {
                samples[run - BENCH_WARMUP] = t1 - t0;
            }
        }
        g_sink ^= out_b[0] ^ out_b[n - 1U];
        printf(
            "gmw_xor_bytes     (n=%3zu):    %7.3f %s/byte\n", n,
            median_per_elem(samples, BENCH_RUNS, (double)reps * (double)n),
            bench_unit());

        for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
            uint64_t t0 = bench_now();
            for (rep = 0U; rep < reps; rep++) {
                tpc_test_gmw_xor_bytes_const(out_b, ta_b, tb_b, 1U, n);
                __asm__ __volatile__("" : : "r"(out_b) : "memory");
            }
            uint64_t t1 = bench_now();
            if (run >= BENCH_WARMUP) {
                samples[run - BENCH_WARMUP] = t1 - t0;
            }
        }
        g_sink ^= out_b[0] ^ out_b[n - 1U];
        printf(
            "gmw_xor_bytes_c   (n=%3zu):    %7.3f %s/byte\n", n,
            median_per_elem(samples, BENCH_RUNS, (double)reps * (double)n),
            bench_unit());

        for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
            uint64_t t0 = bench_now();
            for (rep = 0U; rep < reps; rep++) {
                tpc_test_gmw_xor_gf128(out_m, ta_m, tb_m, n);
                __asm__ __volatile__("" : : "r"(out_m) : "memory");
            }
            uint64_t t1 = bench_now();
            if (run >= BENCH_WARMUP) {
                samples[run - BENCH_WARMUP] = t1 - t0;
            }
        }
        g_sink ^= out_m[0].w[0] ^ out_m[n - 1U].w[1];
        printf(
            "gmw_xor_gf128     (n=%3zu):    %7.3f %s/elem\n", n,
            median_per_elem(samples, BENCH_RUNS, (double)reps * (double)n),
            bench_unit());

        for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
            uint64_t t0 = bench_now();
            for (rep = 0U; rep < reps; rep++) {
                tpc_test_gmw_xor_gf128_const(out_m, ta_m, tb_m, cval, n);
                __asm__ __volatile__("" : : "r"(out_m) : "memory");
            }
            uint64_t t1 = bench_now();
            if (run >= BENCH_WARMUP) {
                samples[run - BENCH_WARMUP] = t1 - t0;
            }
        }
        g_sink ^= out_m[0].w[0] ^ out_m[n - 1U].w[1];
        printf(
            "gmw_xor_gf128_c   (n=%3zu):    %7.3f %s/elem\n", n,
            median_per_elem(samples, BENCH_RUNS, (double)reps * (double)n),
            bench_unit());

        for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
            uint64_t t0 = bench_now();
            for (rep = 0U; rep < reps; rep++) {
                tpc_test_gmw_eval_and_p0(out_b, out_m, out_k, d_open,
                                         e_open, ta_b, ta_m, ta_k, tb_b,
                                         tb_m, tb_k, tc_b, tc_m, tc_k, n);
                __asm__ __volatile__(""
                                     :
                                     : "r"(out_b), "r"(out_m), "r"(out_k)
                                     : "memory");
            }
            uint64_t t1 = bench_now();
            if (run >= BENCH_WARMUP) {
                samples[run - BENCH_WARMUP] = t1 - t0;
            }
        }
        g_sink ^= out_b[0] ^ out_m[n - 1U].w[0] ^ out_k[n - 1U].w[1];
        printf(
            "gmw_eval_and_p0   (n=%3zu):    %7.2f %s/gate\n", n,
            median_per_elem(samples, BENCH_RUNS, (double)reps * (double)n),
            bench_unit());

        for (run = 0U; run < BENCH_WARMUP + BENCH_RUNS; run++) {
            uint64_t t0 = bench_now();
            for (rep = 0U; rep < reps; rep++) {
                tpc_test_gmw_eval_and_p1(
                    out_b, out_m, out_k, d_open, e_open, ta_b, ta_m, ta_k,
                    tb_b, tb_m, tb_k, tc_b, tc_m, tc_k, n, delta);
                __asm__ __volatile__(""
                                     :
                                     : "r"(out_b), "r"(out_m), "r"(out_k)
                                     : "memory");
            }
            uint64_t t1 = bench_now();
            if (run >= BENCH_WARMUP) {
                samples[run - BENCH_WARMUP] = t1 - t0;
            }
        }
        g_sink ^= out_b[0] ^ out_m[n - 1U].w[0] ^ out_k[n - 1U].w[1];
        printf(
            "gmw_eval_and_p1   (n=%3zu):    %7.2f %s/gate\n", n,
            median_per_elem(samples, BENCH_RUNS, (double)reps * (double)n),
            bench_unit());
    }
}

int main(void)
{
    printf("bench_kernels (unit=%s, runs=%u)\n", bench_unit(), BENCH_RUNS);
    bench_gf128();
    bench_f68_row_checks();
    bench_chal_mul();
    bench_gmw();
    if (g_sink == 0x123456789ABCDEF0ULL) {
        printf("sink\n");
    }
    return 0;
}
