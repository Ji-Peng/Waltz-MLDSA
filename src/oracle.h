/*
 * Domain-separated random oracles of the protocol. Small oracles
 * (tpc_oracle_sid, tpc_oracle_xof) are single-lane SHAKE256 whose first
 * input byte is a one-byte domain tag, followed by an input of fixed
 * layout (integers little-endian). Large-payload oracles (tpc_oracle_dig,
 * tpc_oracle_mac, tpc_oracle_rel) use a 4-way parallel SHAKE256 tree hash
 * with leading leaf/root domain bytes 0x01/0x02 before the oracle tag.
 */

#ifndef TPC_ORACLE_H
#define TPC_ORACLE_H

#include <stddef.h>
#include <stdint.h>

#include "bshare.h"
#include "params.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TPC_TAG_SID 0x01U
#define TPC_TAG_DIG 0x20U
#define TPC_TAG_MAC 0x21U
#define TPC_TAG_REL 0x22U
#define TPC_TAG_XOF 0x23U

#define TPC_PID_BYTES 32U
#define TPC_HASH_BYTES 32U
#define TPC_TAG_BYTES 16U
#define TPC_MU_BYTES 64U

/* Opening context kind of the response round (masked gate inputs). */
#define TPC_CTX_R2 0x07U

/*
 * Pairing identifier from the two party identifiers (each prefixed by its
 * u32 length) and two 32-byte nonces.
 */
void tpc_oracle_sid(uint8_t out[TPC_PID_BYTES], const uint8_t *id0,
                    size_t id0len, const uint8_t *id1, size_t id1len,
                    const uint8_t nonce0[32], const uint8_t nonce1[32]);

/*
 * Digest of an opening of authenticated bits for one attempt:
 * (sid, att, sender i, mu, MAC strings of the opened bits in order).
 */
void tpc_oracle_dig(uint8_t out[TPC_HASH_BYTES],
                    const uint8_t sid[TPC_PID_BYTES], uint32_t att,
                    uint8_t i, const uint8_t mu[TPC_MU_BYTES],
                    const tpc_block128_t *macs, size_t nmacs);

/*
 * Hash of the MACs of an opening of committed values modulo 2^n:
 * (ctx, sender i, elements in the given order). Each element is
 * TPC_GR_DEG uint16 coefficients, serialized as 16 bytes.
 */
void tpc_oracle_mac(uint8_t out[TPC_HASH_BYTES], const uint8_t *ctx,
                    size_t ctxlen, uint8_t i, const uint16_t *elems,
                    size_t nelems);

/*
 * Opening context of the response round: kind, pid, attempt index, a
 * second index fixed to 0, and c~.
 */
size_t tpc_oracle_ctx_r2(uint8_t *out, const uint8_t pid[TPC_PID_BYTES],
                         uint32_t att, const uint8_t *ctilde,
                         size_t ctilde_bytes);

/*
 * Release key from (sid, att, c~, the G Delta*-shares of the fail bits).
 */
void tpc_oracle_rel(uint8_t out[TPC_HASH_BYTES],
                    const uint8_t sid[TPC_PID_BYTES], uint32_t att,
                    const uint8_t *ctilde, size_t ctilde_bytes,
                    const tpc_block128_t *sig, size_t g);

/*
 * Release stream from (sid, att, Krel): two 16-byte tags (one per sender),
 * then two pads of padlen bytes (one per sender).
 */
void tpc_oracle_xof(uint8_t tag0[TPC_TAG_BYTES],
                    uint8_t tag1[TPC_TAG_BYTES], uint8_t *pad0,
                    uint8_t *pad1, size_t padlen,
                    const uint8_t sid[TPC_PID_BYTES], uint32_t att,
                    const uint8_t krel[TPC_HASH_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* TPC_ORACLE_H */
