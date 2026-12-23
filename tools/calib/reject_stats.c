/*
 * Per-key rejection-statistics measurement tool for FIPS 204
 * (ML-DSA-44/65/87) signing.
 *
 * Implements the exact FIPS 204 ML-DSA.Sign_internal attempt pipeline
 * using the repository's FIPS 204 and polynomial helpers backed by
 * mldsa-native, evaluating all four rejection predicates independently
 * on every attempt (||z||_inf >= gamma1 - beta,
 * ||LowBits(w - c s2)||_inf >= gamma2 - beta, ||c t0||_inf >= gamma2,
 * and ||h||_1 > omega) and recording per-key counts, total hint weight,
 * and ||t0||_1 in CSV form.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bshare.h"
#include "fips204.h"
#include "params.h"
#include "poly.h"
#include "prg.h"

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

#define CALIB_MSG_BYTES 32U
#define CALIB_MAX_POLYZ_PACKED 640U
#define CALIB_PRG_DOMAIN 0x63616c6962726e64ULL
#define SELFTEST_KEYS_PER_LEVEL 24U
#define SELFTEST_RNDS_PER_KEY 4U
#define SELFTEST_MAX_ATTEMPTS 8192U

static const uint8_t CALIB_FIXED_MSG[CALIB_MSG_BYTES] = {
    0x6d, 0x6c, 0x64, 0x73, 0x61, 0x2d, 0x72, 0x65, 0x6a, 0x65, 0x63,
    0x74, 0x2d, 0x73, 0x74, 0x61, 0x74, 0x73, 0x2d, 0x66, 0x69, 0x78,
    0x65, 0x64, 0x2d, 0x6d, 0x73, 0x67, 0x2d, 0x76, 0x30, 0x31};

/* Pure ML-DSA empty-context domain separation prefix: 0x00 || 0x00. */
static const uint8_t CALIB_PURE_PRE[2] = {0x00U, 0x00U};

typedef struct {
    tpc_poly_t a_ntt[TPC_MAX_K * TPC_MAX_L];
    tpc_poly_t s1_ntt[TPC_MAX_L];
    tpc_poly_t s2_ntt[TPC_MAX_K];
    tpc_poly_t t0_ntt[TPC_MAX_K];
    uint8_t k_seed[TPC_SEED_BYTES];
    uint8_t tr[TPC_TR_BYTES];
    uint64_t t0_l1;
} key_ctx_t;

typedef struct {
    int ct0_bad;
    int z_bad;
    int r0_bad;
    int hint_bad;
    size_t hint_weight;
} attempt_res_t;

typedef struct {
    uint64_t attempts;
    uint64_t ct0_fail;
    uint64_t z_fail;
    uint64_t r0_fail;
    uint64_t hint_fail;
    uint64_t hint_fail_given_z_r0_ct0_ok;
    uint64_t rejected_given_ct0_ok;
    uint64_t ct0_ok;
    uint64_t hint_weight_sum;
    uint64_t t0_l1;
} key_stats_t;

typedef struct {
    const tpc_params_t *p;
    uint64_t seed;
    size_t key_begin;
    size_t key_end;
    uint64_t attempts_per_key;
    key_stats_t *rows;
    int err;
} worker_t;

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void put_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t out[8], uint64_t v)
{
    put_le32(out, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(out + 4, (uint32_t)(v >> 32));
}

/* Dispatch to mldsa-native's deterministic Sign_internal API. */
static int mldsa_ref_sign_internal(const tpc_params_t *p, uint8_t *sig,
                                   const uint8_t *msg, size_t msglen,
                                   const uint8_t *pre, size_t prelen,
                                   const uint8_t rnd[TPC_RND_BYTES],
                                   const uint8_t *sk)
{
    switch (p->level) {
        case TPC_LEVEL_44:
            return PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(
                sig, msg, msglen, pre, prelen, rnd, sk, 0);
        case TPC_LEVEL_65:
            return PQCP_MLDSA_NATIVE_MLDSA65_signature_internal(
                sig, msg, msglen, pre, prelen, rnd, sk, 0);
        case TPC_LEVEL_87:
            return PQCP_MLDSA_NATIVE_MLDSA87_signature_internal(
                sig, msg, msglen, pre, prelen, rnd, sk, 0);
        default:
            return -1;
    }
}

/* Derive deterministic 32-byte keygen seed xi and 32-byte PRG seed. */
static void derive_key_seeds(uint8_t xi[TPC_SEED_BYTES],
                             uint8_t prg_seed[TPC_PRG_SEED_BYTES],
                             uint64_t seed, tpc_level_t level,
                             size_t key_idx)
{
    uint8_t tag[16];
    uint8_t out[64];
    put_le64(tag, seed);
    put_le32(tag + 8, (uint32_t)level);
    put_le32(tag + 12, (uint32_t)key_idx);
    tpc_shake256(out, sizeof(out), tag, sizeof(tag));
    memcpy(xi, out, TPC_SEED_BYTES);
    memcpy(prg_seed, out + TPC_SEED_BYTES, TPC_PRG_SEED_BYTES);
}

/* Compute mu = SHAKE256(tr || pre || msg, 64). */
static void compute_mu(uint8_t mu[TPC_CRH_BYTES],
                       const uint8_t tr[TPC_TR_BYTES], const uint8_t *pre,
                       size_t prelen, const uint8_t *msg, size_t msglen)
{
    tpc_shake256_t st;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, tr, TPC_TR_BYTES);
    if (prelen > 0U) {
        tpc_shake256_absorb(&st, pre, prelen);
    }
    if (msglen > 0U) {
        tpc_shake256_absorb(&st, msg, msglen);
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, mu, TPC_CRH_BYTES);
    tpc_shake256_release(&st);
}

/* Compute rho'' = SHAKE256(K || rnd || mu, 64). */
static void compute_rhoprime(uint8_t rhoprime[TPC_CRH_BYTES],
                             const uint8_t k_seed[TPC_SEED_BYTES],
                             const uint8_t rnd[TPC_RND_BYTES],
                             const uint8_t mu[TPC_CRH_BYTES])
{
    tpc_shake256_t st;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, k_seed, TPC_SEED_BYTES);
    tpc_shake256_absorb(&st, rnd, TPC_RND_BYTES);
    tpc_shake256_absorb(&st, mu, TPC_CRH_BYTES);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, rhoprime, TPC_CRH_BYTES);
    tpc_shake256_release(&st);
}

/* Decode sk into precomputed NTT representations and ||t0||_1. */
static void key_ctx_init(key_ctx_t *kctx, const uint8_t *sk,
                         const tpc_params_t *p)
{
    uint8_t rho[TPC_SEED_BYTES];
    int32_t s1[TPC_MAX_L * TPC_N];
    int32_t s2[TPC_MAX_K * TPC_N];
    int32_t t0[TPC_MAX_K * TPC_N];
    size_t r;
    size_t m;
    uint64_t l1 = 0ULL;

    tpc_fips_sk_decode(rho, kctx->tr, s1, s2, t0, sk, p);
    /* In FIPS 204 skEncode, K occupies bytes [32, 64) right after rho. */
    memcpy(kctx->k_seed, sk + TPC_SEED_BYTES, TPC_SEED_BYTES);
    tpc_fips_expand_a(kctx->a_ntt, rho, p);

    for (r = 0U; r < p->l; r++) {
        for (m = 0U; m < TPC_N; m++) {
            kctx->s1_ntt[r].coeffs[m] = s1[r * TPC_N + m];
        }
        tpc_poly_ntt(&kctx->s1_ntt[r]);
    }
    for (r = 0U; r < p->k; r++) {
        for (m = 0U; m < TPC_N; m++) {
            int32_t t0_v = t0[r * TPC_N + m];
            kctx->s2_ntt[r].coeffs[m] = s2[r * TPC_N + m];
            kctx->t0_ntt[r].coeffs[m] = t0_v;
            l1 += (uint64_t)((t0_v < 0) ? -t0_v : t0_v);
        }
        tpc_poly_ntt(&kctx->s2_ntt[r]);
        tpc_poly_ntt(&kctx->t0_ntt[r]);
    }
    kctx->t0_l1 = l1;
}

static void unpack_y_poly(int32_t *out, const uint8_t *buf,
                          const tpc_params_t *p)
{
    uint32_t tmp[TPC_N];
    size_t m;
    tpc_unpack_bits(tmp, buf, TPC_N, p->z_bits);
    for (m = 0U; m < TPC_N; m++) {
        out[m] = p->gamma1 - (int32_t)tmp[m];
    }
}

/* FIPS 204 Algorithm 34: ExpandMask(rho'', kappa). */
static void expand_mask(int32_t *y, const uint8_t rhoprime[TPC_CRH_BYTES],
                        uint16_t kappa, const tpc_params_t *p)
{
    uint8_t ext[4][TPC_CRH_BYTES + 2U];
    uint8_t buf[4][CALIB_MAX_POLYZ_PACKED];
    size_t packed = p->polyz_packed_bytes;
    size_t r = 0U;

    while (r + 4U <= p->l) {
        tpc_shake256x4_t st;
        size_t lane;
        for (lane = 0U; lane < 4U; lane++) {
            uint16_t nonce = (uint16_t)(kappa + (uint16_t)(r + lane));
            memcpy(ext[lane], rhoprime, TPC_CRH_BYTES);
            ext[lane][TPC_CRH_BYTES] = (uint8_t)(nonce & 0xFFU);
            ext[lane][TPC_CRH_BYTES + 1U] = (uint8_t)(nonce >> 8);
        }
        tpc_shake256x4_init(&st);
        tpc_shake256x4_absorb(&st, ext[0], ext[1], ext[2], ext[3],
                              TPC_CRH_BYTES + 2U);
        tpc_shake256x4_finalize(&st);
        tpc_shake256x4_squeeze(&st, buf[0], buf[1], buf[2], buf[3],
                               packed);
        tpc_shake256x4_release(&st);
        for (lane = 0U; lane < 4U; lane++) {
            unpack_y_poly(y + (r + lane) * TPC_N, buf[lane], p);
        }
        r += 4U;
    }

    if (p->l - r == 3U) {
        tpc_shake256x4_t st;
        size_t lane;
        for (lane = 0U; lane < 3U; lane++) {
            uint16_t nonce = (uint16_t)(kappa + (uint16_t)(r + lane));
            memcpy(ext[lane], rhoprime, TPC_CRH_BYTES);
            ext[lane][TPC_CRH_BYTES] = (uint8_t)(nonce & 0xFFU);
            ext[lane][TPC_CRH_BYTES + 1U] = (uint8_t)(nonce >> 8);
        }
        memcpy(ext[3], ext[0], TPC_CRH_BYTES + 2U);
        tpc_shake256x4_init(&st);
        tpc_shake256x4_absorb(&st, ext[0], ext[1], ext[2], ext[3],
                              TPC_CRH_BYTES + 2U);
        tpc_shake256x4_finalize(&st);
        tpc_shake256x4_squeeze(&st, buf[0], buf[1], buf[2], buf[3],
                               packed);
        tpc_shake256x4_release(&st);
        for (lane = 0U; lane < 3U; lane++) {
            unpack_y_poly(y + (r + lane) * TPC_N, buf[lane], p);
        }
        r += 3U;
    }

    while (r < p->l) {
        uint16_t nonce = (uint16_t)(kappa + (uint16_t)r);
        memcpy(ext[0], rhoprime, TPC_CRH_BYTES);
        ext[0][TPC_CRH_BYTES] = (uint8_t)(nonce & 0xFFU);
        ext[0][TPC_CRH_BYTES + 1U] = (uint8_t)(nonce >> 8);
        tpc_shake256(buf[0], packed, ext[0], TPC_CRH_BYTES + 2U);
        unpack_y_poly(y + r * TPC_N, buf[0], p);
        r++;
    }
}

/*
 * Run one FIPS 204 Algorithm 7 attempt for (rhoprime, kappa).
 *
 * Evaluates all four checks (z, r0, ct0, hint) independently without
 * short-circuiting. If sig_out is non-NULL and all four checks pass,
 * writes the encoded signature into sig_out and returns 1; returns 0
 * if rejected, or -1 if sig_encode fails unexpectedly.
 */
static int run_attempt(const tpc_params_t *p, const key_ctx_t *kctx,
                       const uint8_t mu[TPC_CRH_BYTES],
                       const uint8_t rhoprime[TPC_CRH_BYTES],
                       uint16_t kappa, attempt_res_t *res,
                       uint8_t *sig_out)
{
    int32_t y[TPC_MAX_L * TPC_N];
    int32_t w[TPC_MAX_K * TPC_N];
    int32_t w1[TPC_MAX_K * TPC_N];
    int32_t z[TPC_MAX_L * TPC_N];
    uint8_t w1enc[TPC_MAX_K * TPC_N];
    uint8_t ctilde[TPC_MAX_CTILDE_BYTES];
    uint8_t h[TPC_MAX_K * TPC_N];
    tpc_chal_t c;
    tpc_poly_t c_ntt;
    tpc_poly_t prod;
    tpc_poly_t prod2;
    size_t kN = p->k * TPC_N;
    size_t w1enc_bytes = p->k * p->polyw1_packed_bytes;
    int32_t z_bound = p->gamma1 - p->beta;
    int32_t r0_bound = p->gamma2 - p->beta;
    int z_bad = 0;
    int r0_bad = 0;
    int ct0_bad = 0;
    size_t wt = 0U;
    size_t i;
    size_t r;
    size_t m;

    /* y <- ExpandMask(rho'', kappa). */
    expand_mask(y, rhoprime, kappa, p);

    /* w <- A y mod q, w1 <- HighBits(w). */
    tpc_fips_matvec(w, kctx->a_ntt, y, p);
    for (i = 0U; i < kN; i++) {
        w1[i] = tpc_fips_highbits(w[i], p->gamma2);
    }

    /* c~ <- H(mu || w1Encode(w1)), c <- SampleInBall(c~). */
    tpc_fips_w1_encode(w1enc, w1, p);
    tpc_fips_h2(ctilde, p->ctilde_bytes, mu, TPC_CRH_BYTES, w1enc,
                w1enc_bytes);
    tpc_fips_sample_in_ball(&c, p, ctilde);

    /* Convert sparse c to NTT form once for s1, s2, t0 products. */
    tpc_poly_zero(&c_ntt);
    for (i = 0U; i < c.w; i++) {
        c_ntt.coeffs[c.pos[i]] = (c.sgn[i] > 0) ? 1 : (TPC_Q - 1);
    }
    tpc_poly_ntt(&c_ntt);

    /* z <- y + c s1 and ||z||_inf >= gamma1 - beta. */
    for (r = 0U; r < p->l; r++) {
        tpc_poly_pointwise_mont(&prod, &c_ntt, &kctx->s1_ntt[r]);
        tpc_poly_invntt_tomont(&prod);
        for (m = 0U; m < TPC_N; m++) {
            int32_t cs1_m = tpc_center_q(prod.coeffs[m]);
            int32_t zv = y[r * TPC_N + m] + cs1_m;
            z[r * TPC_N + m] = zv;
            if (zv >= z_bound || zv <= -z_bound) {
                z_bad = 1;
            }
        }
    }

    /*
     * Compute r0 = LowBits(w - c s2), c t0, and
     * h = MakeHint(-c t0, w - c s2 + c t0) for every coordinate.
     */
    for (r = 0U; r < p->k; r++) {
        tpc_poly_pointwise_mont(&prod, &c_ntt, &kctx->s2_ntt[r]);
        tpc_poly_invntt_tomont(&prod);
        tpc_poly_pointwise_mont(&prod2, &c_ntt, &kctx->t0_ntt[r]);
        tpc_poly_invntt_tomont(&prod2);
        for (m = 0U; m < TPC_N; m++) {
            size_t j = r * TPC_N + m;
            int32_t cs2_m = tpc_center_q(prod.coeffs[m]);
            int32_t ct0_m = tpc_center_q(prod2.coeffs[m]);
            int32_t v = tpc_mod_q((int64_t)w[j] - (int64_t)cs2_m);
            int32_t r1;
            int32_t r0;
            int32_t r_plus_ct0;
            int32_t h1;
            uint8_t hb;

            if (ct0_m >= p->gamma2 || ct0_m <= -p->gamma2) {
                ct0_bad = 1;
            }
            tpc_fips_decompose(v, p->gamma2, &r1, &r0);
            if (r0 >= r0_bound || r0 <= -r0_bound) {
                r0_bad = 1;
            }
            r_plus_ct0 = tpc_mod_q((int64_t)v + (int64_t)ct0_m);
            h1 = tpc_fips_highbits(r_plus_ct0, p->gamma2);
            hb = (uint8_t)(h1 != r1);
            h[j] = hb;
            wt += (size_t)hb;
        }
    }

    res->ct0_bad = ct0_bad;
    res->z_bad = z_bad;
    res->r0_bad = r0_bad;
    res->hint_bad = (wt > p->omega) ? 1 : 0;
    res->hint_weight = wt;

    if (!z_bad && !r0_bad && !ct0_bad && !res->hint_bad) {
        if (sig_out != NULL) {
            if (tpc_fips_sig_encode(sig_out, ctilde, z, h, p) != 0) {
                return -1;
            }
        }
        return 1;
    }
    return 0;
}

static key_ctx_t *alloc_key_ctx(void)
{
    void *ptr = NULL;
    if (posix_memalign(&ptr, 64U, sizeof(key_ctx_t)) != 0) {
        return NULL;
    }
    return (key_ctx_t *)ptr;
}

static void *worker_run(void *arg)
{
    worker_t *W = (worker_t *)arg;
    const tpc_params_t *p = W->p;
    key_ctx_t *kctx = alloc_key_ctx();
    uint8_t pk[TPC_MAX_PK_BYTES];
    uint8_t sk[TPC_MAX_SK_BYTES];
    size_t ki;

    if (kctx == NULL) {
        W->err = 1;
        return NULL;
    }

    for (ki = W->key_begin; ki < W->key_end; ki++) {
        uint8_t xi[TPC_SEED_BYTES];
        uint8_t prg_seed[TPC_PRG_SEED_BYTES];
        uint8_t mu[TPC_CRH_BYTES];
        uint8_t rnd[TPC_RND_BYTES];
        uint8_t rhoprime[TPC_CRH_BYTES];
        tpc_prg_t prg;
        key_stats_t row;
        uint64_t att;

        derive_key_seeds(xi, prg_seed, W->seed, p->level, ki);
        if (tpc_fips_keypair(p, pk, sk, xi) != 0) {
            W->err = 1;
            free(kctx);
            return NULL;
        }
        key_ctx_init(kctx, sk, p);
        compute_mu(mu, kctx->tr, CALIB_PURE_PRE, sizeof(CALIB_PURE_PRE),
                   CALIB_FIXED_MSG, sizeof(CALIB_FIXED_MSG));

        tpc_prg_init(&prg, prg_seed, CALIB_PRG_DOMAIN);
        memset(&row, 0, sizeof(row));
        row.attempts = W->attempts_per_key;
        row.t0_l1 = kctx->t0_l1;

        for (att = 0ULL; att < W->attempts_per_key; att++) {
            attempt_res_t res;
            tpc_prg_bytes(&prg, rnd, sizeof(rnd));
            compute_rhoprime(rhoprime, kctx->k_seed, rnd, mu);
            (void)run_attempt(p, kctx, mu, rhoprime, 0U, &res, NULL);

            if (res.ct0_bad) {
                row.ct0_fail++;
            } else {
                row.ct0_ok++;
                if (res.z_bad || res.r0_bad || res.hint_bad) {
                    row.rejected_given_ct0_ok++;
                }
                if (!res.z_bad && !res.r0_bad && res.hint_bad) {
                    row.hint_fail_given_z_r0_ct0_ok++;
                }
            }
            if (res.z_bad) {
                row.z_fail++;
            }
            if (res.r0_bad) {
                row.r0_fail++;
            }
            if (res.hint_bad) {
                row.hint_fail++;
            }
            row.hint_weight_sum += (uint64_t)res.hint_weight;
        }

        tpc_prg_release(&prg);
        W->rows[ki] = row;
    }

    free(kctx);
    return NULL;
}

/*
 * Cross-check our Sign_internal attempt loop against mldsa-native's
 * deterministic signature_internal across all three parameter sets.
 */
static int run_selftest(void)
{
    static const tpc_level_t levels[3] = {TPC_LEVEL_44, TPC_LEVEL_65,
                                          TPC_LEVEL_87};
    key_ctx_t *kctx = alloc_key_ctx();
    uint8_t pk[TPC_MAX_PK_BYTES];
    uint8_t sk[TPC_MAX_SK_BYTES];
    uint8_t sig[TPC_MAX_SIG_BYTES];
    uint8_t ref_sig[TPC_MAX_SIG_BYTES];
    size_t li;

    if (kctx == NULL) {
        fprintf(stderr, "selftest: out of memory\n");
        return 1;
    }

    for (li = 0U; li < 3U; li++) {
        const tpc_params_t *p = tpc_params_get(levels[li]);
        uint64_t total_attempts = 0ULL;
        size_t total_sigs = 0U;
        size_t ki;

        for (ki = 0U; ki < SELFTEST_KEYS_PER_LEVEL; ki++) {
            uint8_t xi[TPC_SEED_BYTES];
            uint8_t prg_seed[TPC_PRG_SEED_BYTES];
            uint8_t mu[TPC_CRH_BYTES];
            tpc_prg_t prg;
            size_t ri;

            derive_key_seeds(xi, prg_seed, 0x53454c4654455354ULL, p->level,
                             ki);
            if (tpc_fips_keypair(p, pk, sk, xi) != 0) {
                fprintf(stderr, "selftest: keygen failed (%s key %zu)\n",
                        p->name, ki);
                free(kctx);
                return 1;
            }
            key_ctx_init(kctx, sk, p);
            compute_mu(mu, kctx->tr, CALIB_PURE_PRE,
                       sizeof(CALIB_PURE_PRE), CALIB_FIXED_MSG,
                       sizeof(CALIB_FIXED_MSG));
            tpc_prg_init(&prg, prg_seed, CALIB_PRG_DOMAIN);

            for (ri = 0U; ri < SELFTEST_RNDS_PER_KEY; ri++) {
                uint8_t rnd[TPC_RND_BYTES];
                uint8_t rhoprime[TPC_CRH_BYTES];
                size_t att;
                int accepted = 0;

                if (ri == 0U) {
                    /* Deterministic FIPS 204 case: rnd = 0^32. */
                    memset(rnd, 0, sizeof(rnd));
                } else {
                    tpc_prg_bytes(&prg, rnd, sizeof(rnd));
                }

                compute_rhoprime(rhoprime, kctx->k_seed, rnd, mu);
                for (att = 0U; att < SELFTEST_MAX_ATTEMPTS; att++) {
                    attempt_res_t res;
                    uint16_t kappa = (uint16_t)(att * p->l);
                    int rc = run_attempt(p, kctx, mu, rhoprime, kappa,
                                         &res, sig);
                    total_attempts++;
                    if (rc < 0) {
                        fprintf(stderr,
                                "selftest: sig_encode failed (%s key %zu "
                                "rnd %zu)\n",
                                p->name, ki, ri);
                        tpc_prg_release(&prg);
                        free(kctx);
                        return 1;
                    }
                    if (rc == 1) {
                        accepted = 1;
                        break;
                    }
                }
                if (!accepted) {
                    fprintf(stderr,
                            "selftest: no accepted attempt (%s key %zu "
                            "rnd %zu)\n",
                            p->name, ki, ri);
                    tpc_prg_release(&prg);
                    free(kctx);
                    return 1;
                }

                if (mldsa_ref_sign_internal(
                        p, ref_sig, CALIB_FIXED_MSG,
                        sizeof(CALIB_FIXED_MSG), CALIB_PURE_PRE,
                        sizeof(CALIB_PURE_PRE), rnd, sk) != 0) {
                    fprintf(stderr,
                            "selftest: mldsa-native sign failed (%s key "
                            "%zu rnd %zu)\n",
                            p->name, ki, ri);
                    tpc_prg_release(&prg);
                    free(kctx);
                    return 1;
                }
                if (memcmp(sig, ref_sig, p->sig_bytes) != 0) {
                    fprintf(stderr,
                            "selftest: signature mismatch (%s key %zu "
                            "rnd %zu)\n",
                            p->name, ki, ri);
                    tpc_prg_release(&prg);
                    free(kctx);
                    return 1;
                }
                if (!tpc_fips_verify(p, sig, CALIB_FIXED_MSG,
                                     sizeof(CALIB_FIXED_MSG), NULL, 0U,
                                     pk)) {
                    fprintf(stderr,
                            "selftest: verify failed (%s key %zu rnd "
                            "%zu)\n",
                            p->name, ki, ri);
                    tpc_prg_release(&prg);
                    free(kctx);
                    return 1;
                }
                total_sigs++;
            }

            tpc_prg_release(&prg);
        }

        printf(
            "SELFTEST PASS: %s (%zu keys x %u rnd = %zu byte-identical "
            "signatures, %" PRIu64 " total attempts)\n",
            p->name, (size_t)SELFTEST_KEYS_PER_LEVEL,
            (unsigned int)SELFTEST_RNDS_PER_KEY, total_sigs,
            total_attempts);
    }

    free(kctx);
    return 0;
}

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s --selftest\n"
            "  %s [-l 44|65|87] [-k keys] [-m attempts] [-s seed] "
            "[-t threads] [-o out.csv]\n",
            prog, prog);
}

static int parse_u64(const char *s, uint64_t *out)
{
    char *end = NULL;
    unsigned long long v;
    if (s == NULL || s[0] == '\0' || s[0] == '-') {
        return -1;
    }
    errno = 0;
    v = strtoull(s, &end, 0);
    if (errno != 0 || end == s || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

int main(int argc, char **argv)
{
    tpc_level_t level = TPC_LEVEL_44;
    size_t n_keys = 200U;
    uint64_t attempts_per_key = 50000ULL;
    uint64_t seed = 1ULL;
    size_t n_threads = 1U;
    const char *out_path = NULL;
    int do_selftest = 0;
    int ai;
    const tpc_params_t *p;
    key_stats_t *rows;
    worker_t *workers;
    pthread_t *tids;
    size_t ti;
    size_t ki;
    double t0;
    double dt;
    FILE *fp = stdout;

    for (ai = 1; ai < argc; ai++) {
        if (strcmp(argv[ai], "--selftest") == 0) {
            do_selftest = 1;
        } else if (strcmp(argv[ai], "-h") == 0 ||
                   strcmp(argv[ai], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if ((strcmp(argv[ai], "-l") == 0 ||
                    strcmp(argv[ai], "--level") == 0) &&
                   ai + 1 < argc) {
            uint64_t v = 0ULL;
            if (parse_u64(argv[++ai], &v) != 0 ||
                (v != 44ULL && v != 65ULL && v != 87ULL)) {
                fprintf(stderr, "invalid level: %s\n", argv[ai]);
                return 1;
            }
            level = (tpc_level_t)v;
        } else if ((strcmp(argv[ai], "-k") == 0 ||
                    strcmp(argv[ai], "--keys") == 0) &&
                   ai + 1 < argc) {
            uint64_t v = 0ULL;
            if (parse_u64(argv[++ai], &v) != 0 || v == 0ULL) {
                fprintf(stderr, "invalid keys: %s\n", argv[ai]);
                return 1;
            }
            n_keys = (size_t)v;
        } else if ((strcmp(argv[ai], "-m") == 0 ||
                    strcmp(argv[ai], "--attempts") == 0) &&
                   ai + 1 < argc) {
            uint64_t v = 0ULL;
            if (parse_u64(argv[++ai], &v) != 0 || v == 0ULL) {
                fprintf(stderr, "invalid attempts: %s\n", argv[ai]);
                return 1;
            }
            attempts_per_key = v;
        } else if ((strcmp(argv[ai], "-s") == 0 ||
                    strcmp(argv[ai], "--seed") == 0) &&
                   ai + 1 < argc) {
            if (parse_u64(argv[++ai], &seed) != 0) {
                fprintf(stderr, "invalid seed: %s\n", argv[ai]);
                return 1;
            }
        } else if ((strcmp(argv[ai], "-t") == 0 ||
                    strcmp(argv[ai], "--threads") == 0) &&
                   ai + 1 < argc) {
            uint64_t v = 0ULL;
            if (parse_u64(argv[++ai], &v) != 0 || v == 0ULL) {
                fprintf(stderr, "invalid threads: %s\n", argv[ai]);
                return 1;
            }
            n_threads = (size_t)v;
        } else if ((strcmp(argv[ai], "-o") == 0 ||
                    strcmp(argv[ai], "--out") == 0) &&
                   ai + 1 < argc) {
            out_path = argv[++ai];
        } else {
            fprintf(stderr, "unknown or incomplete argument: %s\n",
                    argv[ai]);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (do_selftest) {
        return run_selftest();
    }

    p = tpc_params_get(level);
    if (p == NULL) {
        fprintf(stderr, "unsupported level\n");
        return 1;
    }
    if (n_threads > n_keys) {
        n_threads = n_keys;
    }

    rows = (key_stats_t *)calloc(n_keys, sizeof(*rows));
    workers = (worker_t *)calloc(n_threads, sizeof(*workers));
    tids = (pthread_t *)calloc(n_threads, sizeof(*tids));
    if (rows == NULL || workers == NULL || tids == NULL) {
        fprintf(stderr, "out of memory\n");
        free(rows);
        free(workers);
        free(tids);
        return 1;
    }

    t0 = now_sec();
    for (ti = 0U; ti < n_threads; ti++) {
        workers[ti].p = p;
        workers[ti].seed = seed;
        workers[ti].key_begin = (ti * n_keys) / n_threads;
        workers[ti].key_end = ((ti + 1U) * n_keys) / n_threads;
        workers[ti].attempts_per_key = attempts_per_key;
        workers[ti].rows = rows;
        workers[ti].err = 0;
        if (pthread_create(&tids[ti], NULL, worker_run, &workers[ti]) !=
            0) {
            fprintf(stderr, "pthread_create failed\n");
            free(rows);
            free(workers);
            free(tids);
            return 1;
        }
    }
    for (ti = 0U; ti < n_threads; ti++) {
        pthread_join(tids[ti], NULL);
        if (workers[ti].err != 0) {
            fprintf(stderr, "worker %zu failed\n", ti);
            free(rows);
            free(workers);
            free(tids);
            return 1;
        }
    }
    dt = now_sec() - t0;

    if (out_path != NULL) {
        fp = fopen(out_path, "w");
        if (fp == NULL) {
            fprintf(stderr, "cannot open output file %s: %s\n", out_path,
                    strerror(errno));
            free(rows);
            free(workers);
            free(tids);
            return 1;
        }
    }

    fprintf(fp,
            "level,key_idx,attempts,ct0_fail,z_fail,r0_fail,"
            "hint_fail_given_z_r0_ct0_ok,rejected_given_ct0_ok,ct0_ok,"
            "hint_weight_sum,t0_l1,hint_fail\n");
    for (ki = 0U; ki < n_keys; ki++) {
        fprintf(fp,
                "%u,%zu,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
                ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
                ",%" PRIu64 "\n",
                (unsigned int)p->level, ki, rows[ki].attempts,
                rows[ki].ct0_fail, rows[ki].z_fail, rows[ki].r0_fail,
                rows[ki].hint_fail_given_z_r0_ct0_ok,
                rows[ki].rejected_given_ct0_ok, rows[ki].ct0_ok,
                rows[ki].hint_weight_sum, rows[ki].t0_l1,
                rows[ki].hint_fail);
    }

    if (fp != stdout) {
        fclose(fp);
    }
    fprintf(stderr,
            "%s: K=%zu keys x M=%" PRIu64 " attempts (%" PRIu64
            " total) with %zu threads in %.2fs\n",
            p->name, n_keys, attempts_per_key,
            (uint64_t)n_keys * attempts_per_key, n_threads, dt);

    free(rows);
    free(workers);
    free(tids);
    return 0;
}
