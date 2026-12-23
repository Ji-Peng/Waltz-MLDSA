/*
 * SHAKE128/SHAKE256 and seeded PRG wrapper backed by mldsa-native's FIPS
 * 202.
 */

#ifndef TPC_PRG_H
#define TPC_PRG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TPC_PRG_SEED_BYTES 32U
#define TPC_KECCAK_LANES 25U

typedef struct {
    uint64_t s[TPC_KECCAK_LANES];
    unsigned int pos;
} tpc_shake128_t;

typedef struct {
    uint64_t s[TPC_KECCAK_LANES];
    unsigned int pos;
} tpc_shake256_t;

/* Seeded pseudorandom generator backed by SHAKE256. */
typedef struct {
    tpc_shake256_t xof;
} tpc_prg_t;

/* Incremental SHAKE128 API. */
void tpc_shake128_init(tpc_shake128_t *ctx);
void tpc_shake128_absorb(tpc_shake128_t *ctx, const uint8_t *in,
                         size_t inlen);
void tpc_shake128_finalize(tpc_shake128_t *ctx);
void tpc_shake128_squeeze(tpc_shake128_t *ctx, uint8_t *out,
                          size_t outlen);
void tpc_shake128_release(tpc_shake128_t *ctx);

/* Incremental SHAKE256 API. */
void tpc_shake256_init(tpc_shake256_t *ctx);
void tpc_shake256_absorb(tpc_shake256_t *ctx, const uint8_t *in,
                         size_t inlen);
void tpc_shake256_finalize(tpc_shake256_t *ctx);
void tpc_shake256_squeeze(tpc_shake256_t *ctx, uint8_t *out,
                          size_t outlen);
void tpc_shake256_release(tpc_shake256_t *ctx);

/* One-shot SHAKE128 and SHAKE256. */
void tpc_shake128(uint8_t *out, size_t outlen, const uint8_t *in,
                  size_t inlen);
void tpc_shake256(uint8_t *out, size_t outlen, const uint8_t *in,
                  size_t inlen);

/*
 * Initialize a SHAKE256 PRG from a 32-byte seed and 64-bit domain
 * separator.
 */
void tpc_prg_init(tpc_prg_t *prg, const uint8_t seed[TPC_PRG_SEED_BYTES],
                  uint64_t domain_sep);

/* Squeeze `len` pseudorandom bytes from `prg`. */
void tpc_prg_bytes(tpc_prg_t *prg, uint8_t *out, size_t len);

/* Squeeze a uniform little-endian uint32_t / uint64_t. */
uint32_t tpc_prg_u32(tpc_prg_t *prg);
uint64_t tpc_prg_u64(tpc_prg_t *prg);

/* Sample a uniform element in [0, q - 1] via 23-bit rejection sampling. */
int32_t tpc_prg_mod_q(tpc_prg_t *prg);

/* Fill `out[0..len-1]` with uniform elements in [0, q - 1]. */
void tpc_prg_uniform_vec(tpc_prg_t *prg, int32_t *out, size_t len);

/*
 * Expand a 32-byte seed into `len` pseudorandom bytes with four parallel
 * SHAKE128 instances (inputs seed || lane index); the output is the
 * concatenation of 2688-byte chunks taken from the lanes in turn.
 */
void tpc_prg_expand(uint8_t *out, size_t len,
                    const uint8_t seed[TPC_PRG_SEED_BYTES]);

/*
 * Sample `count` uniform elements in [0, q - 1] deterministically from a
 * 32-byte seed using four parallel SHAKE128 lanes and 23-bit rejection
 * sampling (accepting candidates strictly below q).
 */
void tpc_prg_expand_mod_q(uint32_t *out, size_t count,
                          const uint8_t seed[TPC_PRG_SEED_BYTES]);

/* Zeroize and release PRG state. */
void tpc_prg_release(tpc_prg_t *prg);

/* SHAKE128 and SHAKE256 rates in bytes. */
#define TPC_SHAKE128_RATE 168U
#define TPC_SHAKE256_RATE 136U

/* Incremental 4-way parallel SHAKE256 state (4 independent equal-length
 * inputs absorbed in lockstep). */
typedef struct {
    uint64_t s[TPC_KECCAK_LANES * 4U];
    unsigned int pos;
} tpc_shake256x4_t;

void tpc_shake256x4_init(tpc_shake256x4_t *ctx);
void tpc_shake256x4_absorb(tpc_shake256x4_t *ctx, const uint8_t *in0,
                           const uint8_t *in1, const uint8_t *in2,
                           const uint8_t *in3, size_t inlen);
void tpc_shake256x4_finalize(tpc_shake256x4_t *ctx);
void tpc_shake256x4_squeeze(tpc_shake256x4_t *ctx, uint8_t *out0,
                            uint8_t *out1, uint8_t *out2, uint8_t *out3,
                            size_t outlen);
void tpc_shake256x4_release(tpc_shake256x4_t *ctx);

/*
 * Four independent SHAKE256 evaluations of inputs of equal length, each
 * squeezed to outlen <= TPC_SHAKE256_RATE bytes.
 */
void tpc_shake256x4(uint8_t *out0, uint8_t *out1, uint8_t *out2,
                    uint8_t *out3, size_t outlen, const uint8_t *in0,
                    const uint8_t *in1, const uint8_t *in2,
                    const uint8_t *in3, size_t inlen);

/*
 * Eight independent SHAKE256 evaluations of inputs of equal length, each
 * squeezed to outlen <= TPC_SHAKE256_RATE bytes.
 */
void tpc_shake256x8(uint8_t *const out[8], size_t outlen,
                    const uint8_t *const in[8], size_t inlen);

/* Eight-way non-incremental SHAKE128 state (8 independent lanes). */
typedef struct {
    uint64_t s[TPC_KECCAK_LANES * 8U];
} tpc_shake128x8_t;

void tpc_shake128x8_absorb_once(tpc_shake128x8_t *ctx,
                                const uint8_t *const in[8], size_t inlen);
void tpc_shake128x8_squeezeblocks(uint8_t *const out[8], size_t nblocks,
                                  tpc_shake128x8_t *ctx);
void tpc_shake128x8_release(tpc_shake128x8_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* TPC_PRG_H */
