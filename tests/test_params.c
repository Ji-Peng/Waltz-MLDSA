/*
 * Unit test for ML-DSA-44/65/87 and protocol parameters.
 */

#include <stdio.h>
#include <stdlib.h>

#define MLD_CONFIG_CONSTANTS_ONLY
#include "mldsa_native.h"
#include "params.h"

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            return 1;                                                 \
        }                                                             \
    } while (0)

static int check_level(tpc_level_t level, size_t exp_k, size_t exp_l,
                       int32_t exp_eta, size_t exp_tau, int32_t exp_beta,
                       int32_t exp_gamma1, int32_t exp_gamma2,
                       size_t exp_omega, unsigned int exp_n,
                       uint32_t exp_D, size_t exp_ctilde, size_t exp_pk,
                       size_t exp_sk, size_t exp_sig)
{
    const tpc_params_t *p = tpc_params_get(level);
    size_t calc_pk;
    size_t calc_sk;
    size_t calc_sig;

    CHECK(p != NULL, "tpc_params_get returned NULL");
    CHECK(p->level == level, "level mismatch");
    CHECK(p->q == 8380417, "q mismatch");
    CHECK(p->N == 256U, "N mismatch");
    CHECK(p->k == exp_k, "k mismatch");
    CHECK(p->l == exp_l, "l mismatch");
    CHECK(p->eta == exp_eta, "eta mismatch");
    CHECK(p->tau == exp_tau, "tau mismatch");
    CHECK(p->beta == exp_beta, "beta mismatch");
    CHECK((size_t)p->beta == p->tau * (size_t)p->eta, "beta != tau * eta");
    CHECK(p->gamma1 == exp_gamma1, "gamma1 mismatch");
    CHECK(p->gamma2 == exp_gamma2, "gamma2 mismatch");
    CHECK(p->omega == exp_omega, "omega mismatch");
    CHECK(p->n == exp_n, "gate width n mismatch");
    CHECK(p->D == exp_D, "protocol D mismatch");
    CHECK(p->D == (1U << (p->n - 1U)), "D != 2^(n - 1)");
    CHECK((uint32_t)p->beta < p->D, "beta must be strictly less than D");
    CHECK(p->ctilde_bytes == exp_ctilde, "ctilde_bytes mismatch");
    CHECK(p->pk_bytes == exp_pk, "pk_bytes mismatch");
    CHECK(p->sk_bytes == exp_sk, "sk_bytes mismatch");
    CHECK(p->sig_bytes == exp_sig, "sig_bytes mismatch");

    calc_pk = TPC_SEED_BYTES + p->k * TPC_POLYT1_PACKED_BYTES;
    calc_sk = TPC_SEED_BYTES + TPC_SEED_BYTES + TPC_TR_BYTES +
              (p->l + p->k) * p->polyeta_packed_bytes +
              p->k * TPC_POLYT0_PACKED_BYTES;
    calc_sig = p->ctilde_bytes + p->l * p->polyz_packed_bytes +
               p->polyvech_packed_bytes;

    CHECK(calc_pk == p->pk_bytes, "derived pk_bytes mismatch");
    CHECK(calc_sk == p->sk_bytes, "derived sk_bytes mismatch");
    CHECK(calc_sig == p->sig_bytes, "derived sig_bytes mismatch");
    CHECK(p->k <= TPC_MAX_K, "k exceeds TPC_MAX_K");
    CHECK(p->l <= TPC_MAX_L, "l exceeds TPC_MAX_L");
    CHECK(p->pk_bytes <= TPC_MAX_PK_BYTES, "pk_bytes exceeds max");
    CHECK(p->sk_bytes <= TPC_MAX_SK_BYTES, "sk_bytes exceeds max");
    CHECK(p->sig_bytes <= TPC_MAX_SIG_BYTES, "sig_bytes exceeds max");
    return 0;
}

int main(void)
{
    if (check_level(TPC_LEVEL_44, 4U, 4U, 2, 39U, 78, 1 << 17, 95232, 80U,
                    9U, 256U, 32U, MLDSA44_PUBLICKEYBYTES,
                    MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES) != 0) {
        return 1;
    }

    if (check_level(TPC_LEVEL_65, 6U, 5U, 4, 49U, 196, 1 << 19, 261888,
                    55U, 10U, 512U, 48U, MLDSA65_PUBLICKEYBYTES,
                    MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES) != 0) {
        return 1;
    }

    if (check_level(TPC_LEVEL_87, 8U, 7U, 2, 60U, 120, 1 << 19, 261888,
                    75U, 9U, 256U, 64U, MLDSA87_PUBLICKEYBYTES,
                    MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES) != 0) {
        return 1;
    }

    CHECK(tpc_params_get((tpc_level_t)0) == NULL,
          "invalid level 0 should return NULL");
    CHECK(tpc_params_get((tpc_level_t)99) == NULL,
          "invalid level 99 should return NULL");

    printf("test_params: PASS (ML-DSA-44/65/87)\n");
    return 0;
}
