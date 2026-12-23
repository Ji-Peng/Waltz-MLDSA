/*
 * Domain-separated random oracles of the protocol (SHAKE256).
 *
 * Four-way parallel tree hash for large-payload oracles (tpc_oracle_dig,
 * tpc_oracle_mac, tpc_oracle_rel):
 *
 *   Given a header H (starting with the oracle's domain tag) and a bulk
 *   payload P of L bytes:
 *     - Let lane_len = ceil(L / 4). Split P into four contiguous lanes of
 *       lane_len bytes, zero-padding any lane positions at or beyond L:
 *         lane_j[k] = P[j * lane_len + k]  if j * lane_len + k < L
 *                   = 0x00                 otherwise
 *       for j in {0, 1, 2, 3} and 0 <= k < lane_len.
 *     - Compute four 64-byte leaves in parallel with 4-way SHAKE256:
 *         leaf_j = SHAKE256(0xF1 || H || u8(j) || u64le(L) || lane_j, 64).
 *     - Compute the final digest with SHAKE256:
 *         out = SHAKE256(0xF2 || H || u64le(L) || leaf_0 || leaf_1 ||
 *                        leaf_2 || leaf_3, outlen).
 *
 *   The leading 0xF1/0xF2 byte separates leaves from the root while
 *   preserving every oracle's own tag at the start of H. Both bytes lie
 *   outside the one-byte domain tags 0x01..0x4F, so no leaf or root
 *   input can equal the input of a directly tagged oracle call. Encoding L in
 *   both leaves and root makes the zero-padding of trailing lanes
 *   unambiguous.
 */

#include "oracle.h"

#include <stddef.h>
#include <string.h>

#include "prg.h"

#define TREE_DOM_LEAF 0xF1U
#define TREE_DOM_ROOT 0xF2U
#define TREE_LEAF_BYTES 64U

#if (defined(__BYTE_ORDER__) &&                                         \
     __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) ||                      \
    defined(__x86_64__) || defined(__i386__) || defined(__aarch64__) || \
    defined(_M_IX86) || defined(_M_X64) || defined(_M_ARM64)
#    define TPC_HOST_LITTLE_ENDIAN 1
#else
#    define TPC_HOST_LITTLE_ENDIAN 0
#endif

_Static_assert(sizeof(tpc_block128_t) == 16U &&
                   offsetof(tpc_block128_t, lo) == 0U &&
                   offsetof(tpc_block128_t, hi) == 8U,
               "tpc_block128_t must be two contiguous uint64_t values");

typedef struct {
    const uint8_t *p0;
    size_t n0;
    const uint8_t *p1;
    size_t n1;
    const uint8_t *p2;
    size_t n2;
} hdr_parts_t;

static void put_u32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_u64(uint8_t out[8], uint64_t v)
{
    size_t i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

static void absorb_byte(tpc_shake256_t *st, uint8_t b)
{
    tpc_shake256_absorb(st, &b, 1U);
}

static void absorb_u32(tpc_shake256_t *st, uint32_t v)
{
    uint8_t b[4];
    put_u32(b, v);
    tpc_shake256_absorb(st, b, 4U);
}

static void absorb_x4_same(tpc_shake256x4_t *x4, const uint8_t *in,
                           size_t len)
{
    if (len > 0U) {
        tpc_shake256x4_absorb(x4, in, in, in, in, len);
    }
}

static void tree_begin(tpc_shake256x4_t *x4, const hdr_parts_t *h,
                       uint64_t payload_bytes)
{
    static const uint8_t dom = TREE_DOM_LEAF;
    static const uint8_t j0 = 0U;
    static const uint8_t j1 = 1U;
    static const uint8_t j2 = 2U;
    static const uint8_t j3 = 3U;
    uint8_t len_le[8];

    put_u64(len_le, payload_bytes);
    tpc_shake256x4_init(x4);
    absorb_x4_same(x4, &dom, 1U);
    absorb_x4_same(x4, h->p0, h->n0);
    absorb_x4_same(x4, h->p1, h->n1);
    absorb_x4_same(x4, h->p2, h->n2);
    tpc_shake256x4_absorb(x4, &j0, &j1, &j2, &j3, 1U);
    absorb_x4_same(x4, len_le, sizeof(len_le));
}

static void tree_finish(uint8_t *out, size_t outlen, tpc_shake256x4_t *x4,
                        const hdr_parts_t *h, uint64_t payload_bytes)
{
    uint8_t leaves[4][TREE_LEAF_BYTES];
    uint8_t len_le[8];
    tpc_shake256_t root;

    tpc_shake256x4_finalize(x4);
    tpc_shake256x4_squeeze(x4, leaves[0], leaves[1], leaves[2], leaves[3],
                           TREE_LEAF_BYTES);
    tpc_shake256x4_release(x4);

    put_u64(len_le, payload_bytes);
    tpc_shake256_init(&root);
    absorb_byte(&root, TREE_DOM_ROOT);
    if (h->n0 > 0U) {
        tpc_shake256_absorb(&root, h->p0, h->n0);
    }
    if (h->n1 > 0U) {
        tpc_shake256_absorb(&root, h->p1, h->n1);
    }
    if (h->n2 > 0U) {
        tpc_shake256_absorb(&root, h->p2, h->n2);
    }
    tpc_shake256_absorb(&root, len_le, sizeof(len_le));
    tpc_shake256_absorb(&root, leaves[0], TREE_LEAF_BYTES);
    tpc_shake256_absorb(&root, leaves[1], TREE_LEAF_BYTES);
    tpc_shake256_absorb(&root, leaves[2], TREE_LEAF_BYTES);
    tpc_shake256_absorb(&root, leaves[3], TREE_LEAF_BYTES);
    tpc_shake256_finalize(&root);
    tpc_shake256_squeeze(&root, out, outlen);
    tpc_shake256_release(&root);
    memset(leaves, 0, sizeof(leaves));
}

#if TPC_HOST_LITTLE_ENDIAN
static void tree_absorb_bytes(tpc_shake256x4_t *x4, const uint8_t *payload,
                              size_t len)
{
    size_t lane_len = (len + 3U) / 4U;
    size_t full = (len > 3U * lane_len) ? (len - 3U * lane_len) : 0U;
    size_t rem = lane_len - full;

    if (full > 0U) {
        tpc_shake256x4_absorb(x4, payload, payload + lane_len,
                              payload + 2U * lane_len,
                              payload + 3U * lane_len, full);
    }
    if (rem > 0U) {
        uint8_t tail[4][4];
        size_t j;
        size_t k;
        memset(tail, 0, sizeof(tail));
        for (j = 0U; j < 4U; j++) {
            size_t base = j * lane_len + full;
            for (k = 0U; k < rem; k++) {
                if (base + k < len) {
                    tail[j][k] = payload[base + k];
                }
            }
        }
        tpc_shake256x4_absorb(x4, tail[0], tail[1], tail[2], tail[3], rem);
    }
}
#else
#    define BE_CHUNK_BYTES 512U

static uint8_t u16_byte_le(const uint16_t *v, size_t byte_idx)
{
    uint16_t w = v[byte_idx >> 1];
    return (byte_idx & 1U) == 0U ? (uint8_t)(w & 0xFFU)
                                 : (uint8_t)(w >> 8);
}

static uint8_t block_byte_le(const tpc_block128_t *b, size_t byte_idx)
{
    const tpc_block128_t *el = &b[byte_idx >> 4];
    unsigned int off = (unsigned int)(byte_idx & 15U);
    uint64_t w = (off < 8U) ? el->lo : el->hi;
    return (uint8_t)((w >> (8U * (off & 7U))) & 0xFFU);
}

static void tree_absorb_u16_be(tpc_shake256x4_t *x4, const uint16_t *v,
                               size_t count)
{
    size_t len = count * 2U;
    size_t lane_len = (len + 3U) / 4U;
    uint8_t buf[4][BE_CHUNK_BYTES];
    size_t off = 0U;

    while (off < lane_len) {
        size_t c = (lane_len - off < BE_CHUNK_BYTES) ? (lane_len - off)
                                                     : BE_CHUNK_BYTES;
        size_t j;
        size_t k;
        for (j = 0U; j < 4U; j++) {
            size_t base = j * lane_len + off;
            for (k = 0U; k < c; k++) {
                size_t idx = base + k;
                buf[j][k] = (idx < len) ? u16_byte_le(v, idx) : 0U;
            }
        }
        tpc_shake256x4_absorb(x4, buf[0], buf[1], buf[2], buf[3], c);
        off += c;
    }
    memset(buf, 0, sizeof(buf));
}

static void tree_absorb_blocks_be(tpc_shake256x4_t *x4,
                                  const tpc_block128_t *b, size_t count)
{
    size_t len = count * 16U;
    size_t lane_len = (len + 3U) / 4U;
    uint8_t buf[4][BE_CHUNK_BYTES];
    size_t off = 0U;

    while (off < lane_len) {
        size_t c = (lane_len - off < BE_CHUNK_BYTES) ? (lane_len - off)
                                                     : BE_CHUNK_BYTES;
        size_t j;
        size_t k;
        for (j = 0U; j < 4U; j++) {
            size_t base = j * lane_len + off;
            for (k = 0U; k < c; k++) {
                size_t idx = base + k;
                buf[j][k] = (idx < len) ? block_byte_le(b, idx) : 0U;
            }
        }
        tpc_shake256x4_absorb(x4, buf[0], buf[1], buf[2], buf[3], c);
        off += c;
    }
    memset(buf, 0, sizeof(buf));
}
#endif

static void tree_hash_blocks(uint8_t *out, size_t outlen,
                             const hdr_parts_t *h,
                             const tpc_block128_t *blocks, size_t nblocks)
{
    tpc_shake256x4_t x4;
    size_t len = nblocks * 16U;

    tree_begin(&x4, h, (uint64_t)len);
#if TPC_HOST_LITTLE_ENDIAN
    tree_absorb_bytes(&x4, (const uint8_t *)blocks, len);
#else
    tree_absorb_blocks_be(&x4, blocks, nblocks);
#endif
    tree_finish(out, outlen, &x4, h, (uint64_t)len);
}

static void tree_hash_u16(uint8_t *out, size_t outlen,
                          const hdr_parts_t *h, const uint16_t *vals,
                          size_t nvals)
{
    tpc_shake256x4_t x4;
    size_t len = nvals * sizeof(uint16_t);

    tree_begin(&x4, h, (uint64_t)len);
#if TPC_HOST_LITTLE_ENDIAN
    tree_absorb_bytes(&x4, (const uint8_t *)vals, len);
#else
    tree_absorb_u16_be(&x4, vals, nvals);
#endif
    tree_finish(out, outlen, &x4, h, (uint64_t)len);
}

void tpc_oracle_sid(uint8_t out[TPC_PID_BYTES], const uint8_t *id0,
                    size_t id0len, const uint8_t *id1, size_t id1len,
                    const uint8_t nonce0[32], const uint8_t nonce1[32])
{
    tpc_shake256_t st;
    tpc_shake256_init(&st);
    absorb_byte(&st, TPC_TAG_SID);
    absorb_u32(&st, (uint32_t)id0len);
    tpc_shake256_absorb(&st, id0, id0len);
    absorb_u32(&st, (uint32_t)id1len);
    tpc_shake256_absorb(&st, id1, id1len);
    tpc_shake256_absorb(&st, nonce0, 32U);
    tpc_shake256_absorb(&st, nonce1, 32U);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, TPC_PID_BYTES);
    tpc_shake256_release(&st);
}

void tpc_oracle_dig(uint8_t out[TPC_HASH_BYTES],
                    const uint8_t sid[TPC_PID_BYTES], uint32_t att,
                    uint8_t i, const uint8_t mu[TPC_MU_BYTES],
                    const tpc_block128_t *macs, size_t nmacs)
{
    uint8_t hdr[1U + TPC_PID_BYTES + 4U + 1U + TPC_MU_BYTES];
    hdr_parts_t h;

    hdr[0] = TPC_TAG_DIG;
    memcpy(hdr + 1, sid, TPC_PID_BYTES);
    put_u32(hdr + 1 + TPC_PID_BYTES, att);
    hdr[5 + TPC_PID_BYTES] = i;
    memcpy(hdr + 6 + TPC_PID_BYTES, mu, TPC_MU_BYTES);

    h.p0 = hdr;
    h.n0 = sizeof(hdr);
    h.p1 = NULL;
    h.n1 = 0U;
    h.p2 = NULL;
    h.n2 = 0U;
    tree_hash_blocks(out, TPC_HASH_BYTES, &h, macs, nmacs);
}

void tpc_oracle_mac(uint8_t out[TPC_HASH_BYTES], const uint8_t *ctx,
                    size_t ctxlen, uint8_t i, const uint16_t *elems,
                    size_t nelems)
{
    uint8_t tag = TPC_TAG_MAC;
    hdr_parts_t h;

    h.p0 = &tag;
    h.n0 = 1U;
    h.p1 = ctx;
    h.n1 = ctxlen;
    h.p2 = &i;
    h.n2 = 1U;
    tree_hash_u16(out, TPC_HASH_BYTES, &h, elems, nelems * TPC_GR_DEG);
}

size_t tpc_oracle_ctx_r2(uint8_t *out, const uint8_t pid[TPC_PID_BYTES],
                         uint32_t att, const uint8_t *ctilde,
                         size_t ctilde_bytes)
{
    out[0] = TPC_CTX_R2;
    memcpy(out + 1, pid, TPC_PID_BYTES);
    put_u32(out + 1 + TPC_PID_BYTES, att);
    put_u32(out + 5 + TPC_PID_BYTES, 0U);
    memcpy(out + 9 + TPC_PID_BYTES, ctilde, ctilde_bytes);
    return 9U + TPC_PID_BYTES + ctilde_bytes;
}

void tpc_oracle_rel(uint8_t out[TPC_HASH_BYTES],
                    const uint8_t sid[TPC_PID_BYTES], uint32_t att,
                    const uint8_t *ctilde, size_t ctilde_bytes,
                    const tpc_block128_t *sig, size_t g)
{
    uint8_t hdr[1U + TPC_PID_BYTES + 4U];
    hdr_parts_t h;

    hdr[0] = TPC_TAG_REL;
    memcpy(hdr + 1, sid, TPC_PID_BYTES);
    put_u32(hdr + 1 + TPC_PID_BYTES, att);

    h.p0 = hdr;
    h.n0 = sizeof(hdr);
    h.p1 = ctilde;
    h.n1 = ctilde_bytes;
    h.p2 = NULL;
    h.n2 = 0U;
    tree_hash_blocks(out, TPC_HASH_BYTES, &h, sig, g);
}

void tpc_oracle_xof(uint8_t tag0[TPC_TAG_BYTES],
                    uint8_t tag1[TPC_TAG_BYTES], uint8_t *pad0,
                    uint8_t *pad1, size_t padlen,
                    const uint8_t sid[TPC_PID_BYTES], uint32_t att,
                    const uint8_t krel[TPC_HASH_BYTES])
{
    tpc_shake256_t st;
    tpc_shake256_init(&st);
    absorb_byte(&st, TPC_TAG_XOF);
    tpc_shake256_absorb(&st, sid, TPC_PID_BYTES);
    absorb_u32(&st, att);
    tpc_shake256_absorb(&st, krel, TPC_HASH_BYTES);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, tag0, TPC_TAG_BYTES);
    tpc_shake256_squeeze(&st, tag1, TPC_TAG_BYTES);
    tpc_shake256_squeeze(&st, pad0, padlen);
    tpc_shake256_squeeze(&st, pad1, padlen);
    tpc_shake256_release(&st);
}
