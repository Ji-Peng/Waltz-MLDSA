/*
 * Boolean-share utilities: bit vectors, byte XOR, and 128-bit blocks.
 */

#include "bshare.h"

#include <stdlib.h>
#include <string.h>

static uint8_t tail_mask(size_t nbits)
{
    unsigned int rem = (unsigned int)(nbits & 7U);
    if (rem == 0U) {
        return 0xFFU;
    }
    return (uint8_t)((1U << rem) - 1U);
}

void tpc_block128_xor_arr(tpc_block128_t *dst, const tpc_block128_t *a,
                          const tpc_block128_t *b, size_t n)
{
    size_t i;
    for (i = 0U; i < n; i++) {
        dst[i] = tpc_block128_xor(a[i], b[i]);
    }
}

void tpc_xor_bytes(uint8_t *dst, const uint8_t *a, const uint8_t *b,
                   size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        dst[i] = (uint8_t)(a[i] ^ b[i]);
    }
}

void tpc_xor_bytes_inplace(uint8_t *dst, const uint8_t *src, size_t len)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        dst[i] = (uint8_t)(dst[i] ^ src[i]);
    }
}

int tpc_bitvec_alloc(tpc_bitvec_t *v, size_t nbits)
{
    size_t nbytes;
    if (v == NULL) {
        return -1;
    }
    nbytes = TPC_BITVEC_BYTES(nbits);
    if (nbytes == 0U) {
        v->bytes = NULL;
        v->nbits = 0U;
        return 0;
    }
    v->bytes = (uint8_t *)calloc(nbytes, 1U);
    if (v->bytes == NULL) {
        v->nbits = 0U;
        return -1;
    }
    v->nbits = nbits;
    return 0;
}

void tpc_bitvec_free(tpc_bitvec_t *v)
{
    if (v == NULL) {
        return;
    }
    free(v->bytes);
    v->bytes = NULL;
    v->nbits = 0U;
}

void tpc_bitvec_zero(tpc_bitvec_t *v)
{
    size_t nbytes = TPC_BITVEC_BYTES(v->nbits);
    if (nbytes > 0U) {
        memset(v->bytes, 0, nbytes);
    }
}

void tpc_bitvec_mask_tail(tpc_bitvec_t *v)
{
    size_t nbytes = TPC_BITVEC_BYTES(v->nbits);
    if (nbytes > 0U) {
        v->bytes[nbytes - 1U] =
            (uint8_t)(v->bytes[nbytes - 1U] & tail_mask(v->nbits));
    }
}

void tpc_bitvec_xor(tpc_bitvec_t *dst, const tpc_bitvec_t *a,
                    const tpc_bitvec_t *b)
{
    size_t nbytes = TPC_BITVEC_BYTES(dst->nbits);
    tpc_xor_bytes(dst->bytes, a->bytes, b->bytes, nbytes);
    tpc_bitvec_mask_tail(dst);
}

void tpc_bitvec_and(tpc_bitvec_t *dst, const tpc_bitvec_t *a,
                    const tpc_bitvec_t *b)
{
    size_t i;
    size_t nbytes = TPC_BITVEC_BYTES(dst->nbits);
    for (i = 0U; i < nbytes; i++) {
        dst->bytes[i] = (uint8_t)(a->bytes[i] & b->bytes[i]);
    }
    tpc_bitvec_mask_tail(dst);
}

void tpc_bitvec_not(tpc_bitvec_t *dst, const tpc_bitvec_t *a)
{
    size_t i;
    size_t nbytes = TPC_BITVEC_BYTES(dst->nbits);
    for (i = 0U; i < nbytes; i++) {
        dst->bytes[i] = (uint8_t)~a->bytes[i];
    }
    tpc_bitvec_mask_tail(dst);
}

size_t tpc_bitvec_popcount(const tpc_bitvec_t *v)
{
    size_t i;
    size_t total = 0U;
    size_t nbytes = TPC_BITVEC_BYTES(v->nbits);
    for (i = 0U; i < nbytes; i++) {
        uint8_t byte = v->bytes[i];
        if (i + 1U == nbytes) {
            byte = (uint8_t)(byte & tail_mask(v->nbits));
        }
        while (byte != 0U) {
            byte = (uint8_t)(byte & (uint8_t)(byte - 1U));
            total++;
        }
    }
    return total;
}

int tpc_bitvec_equal(const tpc_bitvec_t *a, const tpc_bitvec_t *b)
{
    size_t nbytes;
    uint8_t mask;
    if (a->nbits != b->nbits) {
        return 0;
    }
    nbytes = TPC_BITVEC_BYTES(a->nbits);
    if (nbytes == 0U) {
        return 1;
    }
    if (nbytes > 1U && memcmp(a->bytes, b->bytes, nbytes - 1U) != 0) {
        return 0;
    }
    mask = tail_mask(a->nbits);
    return ((a->bytes[nbytes - 1U] ^ b->bytes[nbytes - 1U]) & mask) == 0U;
}

void tpc_bitvec_pack_u32(tpc_bitvec_t *v, size_t bit_offset, uint32_t val,
                         unsigned int width)
{
    unsigned int i;
    for (i = 0U; i < width; i++) {
        tpc_bitvec_set(v, bit_offset + i, (uint8_t)((val >> i) & 1U));
    }
}

uint32_t tpc_bitvec_unpack_u32(const tpc_bitvec_t *v, size_t bit_offset,
                               unsigned int width)
{
    unsigned int i;
    uint32_t val = 0U;
    for (i = 0U; i < width; i++) {
        val |= ((uint32_t)tpc_bitvec_get(v, bit_offset + i)) << i;
    }
    return val;
}

void tpc_pack_bits(uint8_t *out, const uint32_t *v, size_t cnt,
                   unsigned int bits)
{
    size_t i;
    uint64_t acc = 0ULL;
    unsigned int nacc = 0U;
    size_t o = 0U;
    for (i = 0U; i < cnt; i++) {
        acc |= (uint64_t)v[i] << nacc;
        nacc += bits;
        while (nacc >= 8U) {
            out[o++] = (uint8_t)(acc & 0xFFU);
            acc >>= 8;
            nacc -= 8U;
        }
    }
    if (nacc > 0U) {
        out[o] = (uint8_t)(acc & 0xFFU);
    }
}

void tpc_unpack_bits(uint32_t *v, const uint8_t *in, size_t cnt,
                     unsigned int bits)
{
    size_t i;
    uint64_t acc = 0ULL;
    unsigned int nacc = 0U;
    size_t o = 0U;
    uint32_t mask = (bits >= 32U) ? 0xFFFFFFFFU : ((1U << bits) - 1U);
    for (i = 0U; i < cnt; i++) {
        while (nacc < bits) {
            acc |= (uint64_t)in[o++] << nacc;
            nacc += 8U;
        }
        v[i] = (uint32_t)(acc & mask);
        acc >>= bits;
        nacc -= bits;
    }
}
