/*
 * ML-DSA-44/65/87 (FIPS 204) and two-party signing protocol parameters.
 */

#ifndef TPC_PARAMS_H
#define TPC_PARAMS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Shared FIPS 204 ring and hash parameters. */
#define TPC_Q 8380417
#define TPC_Q_U32 8380417U
#define TPC_Q_HALF ((TPC_Q + 1) / 2)
#define TPC_N 256U
#define TPC_MLDSA_D 13U

#define TPC_SEED_BYTES 32U
#define TPC_CRH_BYTES 64U
#define TPC_TR_BYTES 64U
#define TPC_RND_BYTES 32U

#define TPC_POLYT1_PACKED_BYTES 320U
#define TPC_POLYT0_PACKED_BYTES 416U

/* Maximum module dimensions across ML-DSA-44/65/87. */
#define TPC_MAX_K 8U
#define TPC_MAX_L 7U
#define TPC_MAX_PK_BYTES 2592U
#define TPC_MAX_SK_BYTES 4896U
#define TPC_MAX_SIG_BYTES 4627U
#define TPC_MAX_CTILDE_BYTES 64U
#define TPC_MAX_TAU 60U

/*
 * Commitments to values modulo 2^n carry one MAC per repetition; each MAC
 * is an element of the Galois ring GR(2^n, 8) (8 coefficients).
 */
#define TPC_MAC_REPS 9U
#define TPC_GR_DEG 8U

/* ML-DSA-44 parameters. */
#define TPC_44_K 4U
#define TPC_44_L 4U
#define TPC_44_ETA 2
#define TPC_44_TAU 39U
#define TPC_44_BETA 78
#define TPC_44_GAMMA1 (1 << 17)
#define TPC_44_GAMMA2 ((TPC_Q - 1) / 88)
#define TPC_44_OMEGA 80U
#define TPC_44_GATE_N 9U
#define TPC_44_W1_BITS 6U
#define TPC_44_Z_BITS 18U
#define TPC_44_W0_BITS 18U
#define TPC_44_TABLE_LO 16U
#define TPC_44_D 256U
#define TPC_44_CTILDE_BYTES 32U
#define TPC_44_POLYZ_PACKED_BYTES 576U
#define TPC_44_POLYW1_PACKED_BYTES 192U
#define TPC_44_POLYETA_PACKED_BYTES 96U
#define TPC_44_POLYVECH_PACKED_BYTES (TPC_44_OMEGA + TPC_44_K)
#define TPC_44_PK_BYTES 1312U
#define TPC_44_SK_BYTES 2560U
#define TPC_44_SIG_BYTES 2420U

/* ML-DSA-65 parameters. */
#define TPC_65_K 6U
#define TPC_65_L 5U
#define TPC_65_ETA 4
#define TPC_65_TAU 49U
#define TPC_65_BETA 196
#define TPC_65_GAMMA1 (1 << 19)
#define TPC_65_GAMMA2 ((TPC_Q - 1) / 32)
#define TPC_65_OMEGA 55U
#define TPC_65_GATE_N 10U
#define TPC_65_W1_BITS 4U
#define TPC_65_Z_BITS 20U
#define TPC_65_W0_BITS 19U
#define TPC_65_TABLE_LO 32U
#define TPC_65_D 512U
#define TPC_65_CTILDE_BYTES 48U
#define TPC_65_POLYZ_PACKED_BYTES 640U
#define TPC_65_POLYW1_PACKED_BYTES 128U
#define TPC_65_POLYETA_PACKED_BYTES 128U
#define TPC_65_POLYVECH_PACKED_BYTES (TPC_65_OMEGA + TPC_65_K)
#define TPC_65_PK_BYTES 1952U
#define TPC_65_SK_BYTES 4032U
#define TPC_65_SIG_BYTES 3309U

/* ML-DSA-87 parameters. */
#define TPC_87_K 8U
#define TPC_87_L 7U
#define TPC_87_ETA 2
#define TPC_87_TAU 60U
#define TPC_87_BETA 120
#define TPC_87_GAMMA1 (1 << 19)
#define TPC_87_GAMMA2 ((TPC_Q - 1) / 32)
#define TPC_87_OMEGA 75U
#define TPC_87_GATE_N 9U
#define TPC_87_W1_BITS 4U
#define TPC_87_Z_BITS 20U
#define TPC_87_W0_BITS 19U
#define TPC_87_TABLE_LO 16U
#define TPC_87_D 256U
#define TPC_87_CTILDE_BYTES 64U
#define TPC_87_POLYZ_PACKED_BYTES 640U
#define TPC_87_POLYW1_PACKED_BYTES 128U
#define TPC_87_POLYETA_PACKED_BYTES 96U
#define TPC_87_POLYVECH_PACKED_BYTES (TPC_87_OMEGA + TPC_87_K)
#define TPC_87_PK_BYTES 2592U
#define TPC_87_SK_BYTES 4896U
#define TPC_87_SIG_BYTES 4627U

typedef enum {
    TPC_LEVEL_44 = 44,
    TPC_LEVEL_65 = 65,
    TPC_LEVEL_87 = 87
} tpc_level_t;

typedef struct {
    tpc_level_t level;
    const char *name;
    int32_t q;
    size_t N;
    size_t k;
    size_t l;
    int32_t eta;
    size_t tau;
    int32_t beta;
    int32_t gamma1;
    int32_t gamma2;
    size_t omega;
    /* Bit width of the protocol's per-coefficient gate. */
    unsigned int n;
    /* Per-level protocol bound D = 2^(n - 1). */
    uint32_t D;
    /* Bits of one w1 coefficient (6 for ML-DSA-44, 4 otherwise). */
    unsigned int w1_bits;
    /* a = log2(2 gamma1): bits of the nonce encoding gamma1 - y. */
    unsigned int z_bits;
    /* Bits of 2 gamma2. */
    unsigned int w0_bits;
    /* Comparison table shape D = 16 x table_lo. */
    unsigned int table_lo;
    /* Gates per attempt: (l + k) N, z gates first, then w gates. */
    size_t gates;
    size_t ctilde_bytes;
    size_t polyz_packed_bytes;
    size_t polyw1_packed_bytes;
    size_t polyeta_packed_bytes;
    size_t polyvech_packed_bytes;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t sig_bytes;
} tpc_params_t;

/*
 * Return the parameter descriptor for `level` (44, 65, or 87),
 * or NULL if `level` is unsupported.
 */
const tpc_params_t *tpc_params_get(tpc_level_t level);

#ifdef __cplusplus
}
#endif

#endif /* TPC_PARAMS_H */
