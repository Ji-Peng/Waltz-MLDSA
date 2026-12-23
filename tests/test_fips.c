/*
 * FIPS 204 sanity check: keygen, sign, and verify one message per level
 * (ML-DSA-44, ML-DSA-65, ML-DSA-87) using vendored mldsa-native.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
            return 1;                                                 \
        }                                                             \
    } while (0)

static int test_level_44(void)
{
    uint8_t seed[MLDSA_SEEDBYTES];
    uint8_t rnd[MLDSA_RNDBYTES];
    uint8_t pk[MLDSA44_PUBLICKEYBYTES];
    uint8_t sk[MLDSA44_SECRETKEYBYTES];
    uint8_t sig[MLDSA44_BYTES];
    const uint8_t msg[] = "two-party ML-DSA-44 sanity check message";
    const uint8_t pre[2] = {0x00U, 0x00U};
    uint8_t bad_sig[MLDSA44_BYTES];
    size_t i;

    for (i = 0U; i < MLDSA_SEEDBYTES; i++) {
        seed[i] = (uint8_t)(0x44U + i);
    }
    memset(rnd, 0, sizeof(rnd));

    CHECK(PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal(pk, sk, seed) == 0,
          "ML-DSA-44 keypair_internal failed");
    CHECK(
        PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(
            sig, msg, sizeof(msg) - 1U, pre, sizeof(pre), rnd, sk, 0) == 0,
        "ML-DSA-44 signature_internal failed");
    CHECK(PQCP_MLDSA_NATIVE_MLDSA44_verify_internal(
              sig, msg, sizeof(msg) - 1U, pre, sizeof(pre), pk, 0) == 0,
          "ML-DSA-44 verify_internal failed");
    CHECK(PQCP_MLDSA_NATIVE_MLDSA44_verify(sig, msg, sizeof(msg) - 1U,
                                           NULL, 0U, pk) == 0,
          "ML-DSA-44 verify failed");

    memcpy(bad_sig, sig, sizeof(sig));
    bad_sig[0] ^= 0x01U;
    CHECK(PQCP_MLDSA_NATIVE_MLDSA44_verify(bad_sig, msg, sizeof(msg) - 1U,
                                           NULL, 0U, pk) != 0,
          "ML-DSA-44 accepted corrupted signature");
    return 0;
}

static int test_level_65(void)
{
    uint8_t seed[MLDSA_SEEDBYTES];
    uint8_t rnd[MLDSA_RNDBYTES];
    uint8_t pk[MLDSA65_PUBLICKEYBYTES];
    uint8_t sk[MLDSA65_SECRETKEYBYTES];
    uint8_t sig[MLDSA65_BYTES];
    const uint8_t msg[] = "two-party ML-DSA-65 sanity check message";
    const uint8_t pre[2] = {0x00U, 0x00U};
    uint8_t bad_sig[MLDSA65_BYTES];
    size_t i;

    for (i = 0U; i < MLDSA_SEEDBYTES; i++) {
        seed[i] = (uint8_t)(0x65U + i);
    }
    memset(rnd, 0, sizeof(rnd));

    CHECK(PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal(pk, sk, seed) == 0,
          "ML-DSA-65 keypair_internal failed");
    CHECK(
        PQCP_MLDSA_NATIVE_MLDSA65_signature_internal(
            sig, msg, sizeof(msg) - 1U, pre, sizeof(pre), rnd, sk, 0) == 0,
        "ML-DSA-65 signature_internal failed");
    CHECK(PQCP_MLDSA_NATIVE_MLDSA65_verify_internal(
              sig, msg, sizeof(msg) - 1U, pre, sizeof(pre), pk, 0) == 0,
          "ML-DSA-65 verify_internal failed");
    CHECK(PQCP_MLDSA_NATIVE_MLDSA65_verify(sig, msg, sizeof(msg) - 1U,
                                           NULL, 0U, pk) == 0,
          "ML-DSA-65 verify failed");

    memcpy(bad_sig, sig, sizeof(sig));
    bad_sig[sizeof(sig) - 1U] ^= 0x80U;
    CHECK(PQCP_MLDSA_NATIVE_MLDSA65_verify(bad_sig, msg, sizeof(msg) - 1U,
                                           NULL, 0U, pk) != 0,
          "ML-DSA-65 accepted corrupted signature");
    return 0;
}

static int test_level_87(void)
{
    uint8_t seed[MLDSA_SEEDBYTES];
    uint8_t rnd[MLDSA_RNDBYTES];
    uint8_t pk[MLDSA87_PUBLICKEYBYTES];
    uint8_t sk[MLDSA87_SECRETKEYBYTES];
    uint8_t sig[MLDSA87_BYTES];
    const uint8_t msg[] = "two-party ML-DSA-87 sanity check message";
    const uint8_t pre[2] = {0x00U, 0x00U};
    uint8_t bad_msg[sizeof(msg)];
    size_t i;

    for (i = 0U; i < MLDSA_SEEDBYTES; i++) {
        seed[i] = (uint8_t)(0x87U + i);
    }
    memset(rnd, 0, sizeof(rnd));

    CHECK(PQCP_MLDSA_NATIVE_MLDSA87_keypair_internal(pk, sk, seed) == 0,
          "ML-DSA-87 keypair_internal failed");
    CHECK(
        PQCP_MLDSA_NATIVE_MLDSA87_signature_internal(
            sig, msg, sizeof(msg) - 1U, pre, sizeof(pre), rnd, sk, 0) == 0,
        "ML-DSA-87 signature_internal failed");
    CHECK(PQCP_MLDSA_NATIVE_MLDSA87_verify_internal(
              sig, msg, sizeof(msg) - 1U, pre, sizeof(pre), pk, 0) == 0,
          "ML-DSA-87 verify_internal failed");
    CHECK(PQCP_MLDSA_NATIVE_MLDSA87_verify(sig, msg, sizeof(msg) - 1U,
                                           NULL, 0U, pk) == 0,
          "ML-DSA-87 verify failed");

    memcpy(bad_msg, msg, sizeof(msg));
    bad_msg[0] ^= 0x01U;
    CHECK(PQCP_MLDSA_NATIVE_MLDSA87_verify(sig, bad_msg, sizeof(msg) - 1U,
                                           NULL, 0U, pk) != 0,
          "ML-DSA-87 accepted modified message");
    return 0;
}

int main(void)
{
    if (test_level_44() != 0) {
        return 1;
    }
    if (test_level_65() != 0) {
        return 1;
    }
    if (test_level_87() != 0) {
        return 1;
    }
    printf("test_fips: PASS (ML-DSA-44/65/87 sign & verify)\n");
    return 0;
}
