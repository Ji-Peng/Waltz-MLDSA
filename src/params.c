/*
 * Runtime parameter tables for ML-DSA-44, ML-DSA-65, and ML-DSA-87.
 */

#include "params.h"

static const tpc_params_t g_tpc_params_44 = {
    .level = TPC_LEVEL_44,
    .name = "ML-DSA-44",
    .q = TPC_Q,
    .N = TPC_N,
    .k = TPC_44_K,
    .l = TPC_44_L,
    .eta = TPC_44_ETA,
    .tau = TPC_44_TAU,
    .beta = TPC_44_BETA,
    .gamma1 = TPC_44_GAMMA1,
    .gamma2 = TPC_44_GAMMA2,
    .omega = TPC_44_OMEGA,
    .n = TPC_44_GATE_N,
    .D = TPC_44_D,
    .w1_bits = TPC_44_W1_BITS,
    .z_bits = TPC_44_Z_BITS,
    .w0_bits = TPC_44_W0_BITS,
    .table_lo = TPC_44_TABLE_LO,
    .gates = (TPC_44_L + TPC_44_K) * TPC_N,
    .ctilde_bytes = TPC_44_CTILDE_BYTES,
    .polyz_packed_bytes = TPC_44_POLYZ_PACKED_BYTES,
    .polyw1_packed_bytes = TPC_44_POLYW1_PACKED_BYTES,
    .polyeta_packed_bytes = TPC_44_POLYETA_PACKED_BYTES,
    .polyvech_packed_bytes = TPC_44_POLYVECH_PACKED_BYTES,
    .pk_bytes = TPC_44_PK_BYTES,
    .sk_bytes = TPC_44_SK_BYTES,
    .sig_bytes = TPC_44_SIG_BYTES};

static const tpc_params_t g_tpc_params_65 = {
    .level = TPC_LEVEL_65,
    .name = "ML-DSA-65",
    .q = TPC_Q,
    .N = TPC_N,
    .k = TPC_65_K,
    .l = TPC_65_L,
    .eta = TPC_65_ETA,
    .tau = TPC_65_TAU,
    .beta = TPC_65_BETA,
    .gamma1 = TPC_65_GAMMA1,
    .gamma2 = TPC_65_GAMMA2,
    .omega = TPC_65_OMEGA,
    .n = TPC_65_GATE_N,
    .D = TPC_65_D,
    .w1_bits = TPC_65_W1_BITS,
    .z_bits = TPC_65_Z_BITS,
    .w0_bits = TPC_65_W0_BITS,
    .table_lo = TPC_65_TABLE_LO,
    .gates = (TPC_65_L + TPC_65_K) * TPC_N,
    .ctilde_bytes = TPC_65_CTILDE_BYTES,
    .polyz_packed_bytes = TPC_65_POLYZ_PACKED_BYTES,
    .polyw1_packed_bytes = TPC_65_POLYW1_PACKED_BYTES,
    .polyeta_packed_bytes = TPC_65_POLYETA_PACKED_BYTES,
    .polyvech_packed_bytes = TPC_65_POLYVECH_PACKED_BYTES,
    .pk_bytes = TPC_65_PK_BYTES,
    .sk_bytes = TPC_65_SK_BYTES,
    .sig_bytes = TPC_65_SIG_BYTES};

static const tpc_params_t g_tpc_params_87 = {
    .level = TPC_LEVEL_87,
    .name = "ML-DSA-87",
    .q = TPC_Q,
    .N = TPC_N,
    .k = TPC_87_K,
    .l = TPC_87_L,
    .eta = TPC_87_ETA,
    .tau = TPC_87_TAU,
    .beta = TPC_87_BETA,
    .gamma1 = TPC_87_GAMMA1,
    .gamma2 = TPC_87_GAMMA2,
    .omega = TPC_87_OMEGA,
    .n = TPC_87_GATE_N,
    .D = TPC_87_D,
    .w1_bits = TPC_87_W1_BITS,
    .z_bits = TPC_87_Z_BITS,
    .w0_bits = TPC_87_W0_BITS,
    .table_lo = TPC_87_TABLE_LO,
    .gates = (TPC_87_L + TPC_87_K) * TPC_N,
    .ctilde_bytes = TPC_87_CTILDE_BYTES,
    .polyz_packed_bytes = TPC_87_POLYZ_PACKED_BYTES,
    .polyw1_packed_bytes = TPC_87_POLYW1_PACKED_BYTES,
    .polyeta_packed_bytes = TPC_87_POLYETA_PACKED_BYTES,
    .polyvech_packed_bytes = TPC_87_POLYVECH_PACKED_BYTES,
    .pk_bytes = TPC_87_PK_BYTES,
    .sk_bytes = TPC_87_SK_BYTES,
    .sig_bytes = TPC_87_SIG_BYTES};

const tpc_params_t *tpc_params_get(tpc_level_t level)
{
    switch (level) {
        case TPC_LEVEL_44:
            return &g_tpc_params_44;
        case TPC_LEVEL_65:
            return &g_tpc_params_65;
        case TPC_LEVEL_87:
            return &g_tpc_params_87;
        default:
            return NULL;
    }
}
