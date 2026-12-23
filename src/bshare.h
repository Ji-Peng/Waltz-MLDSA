/*
 * Small Boolean-share utility: packed bit vectors, byte XOR, and 128-bit
 * blocks.
 */

#ifndef TPC_BSHARE_H
#define TPC_BSHARE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Number of bytes required to store `nbits` packed bits. */
#define TPC_BITVEC_BYTES(nbits) (((size_t)(nbits) + 7U) / 8U)

/* 128-bit block for garbled labels, OT masks, and MAC tags. */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} tpc_block128_t;

/* Packed little-endian bit vector view (bit i is (bytes[i / 8] >> (i % 8))
 * & 1). */
typedef struct {
    uint8_t *bytes;
    size_t nbits;
} tpc_bitvec_t;

/* --- 128-bit block helpers --- */

static inline tpc_block128_t tpc_block128_zero(void)
{
    tpc_block128_t b = {0ULL, 0ULL};
    return b;
}

static inline tpc_block128_t tpc_block128_from_u64(uint64_t lo,
                                                   uint64_t hi)
{
    tpc_block128_t b = {lo, hi};
    return b;
}

static inline tpc_block128_t tpc_block128_load_le(const uint8_t in[16])
{
    uint64_t lo = (uint64_t)in[0] | ((uint64_t)in[1] << 8) |
                  ((uint64_t)in[2] << 16) | ((uint64_t)in[3] << 24) |
                  ((uint64_t)in[4] << 32) | ((uint64_t)in[5] << 40) |
                  ((uint64_t)in[6] << 48) | ((uint64_t)in[7] << 56);
    uint64_t hi = (uint64_t)in[8] | ((uint64_t)in[9] << 8) |
                  ((uint64_t)in[10] << 16) | ((uint64_t)in[11] << 24) |
                  ((uint64_t)in[12] << 32) | ((uint64_t)in[13] << 40) |
                  ((uint64_t)in[14] << 48) | ((uint64_t)in[15] << 56);
    return tpc_block128_from_u64(lo, hi);
}

static inline void tpc_block128_store_le(uint8_t out[16], tpc_block128_t b)
{
    size_t i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((b.lo >> (8U * i)) & 0xFFU);
        out[8U + i] = (uint8_t)((b.hi >> (8U * i)) & 0xFFU);
    }
}

static inline tpc_block128_t tpc_block128_xor(tpc_block128_t a,
                                              tpc_block128_t b)
{
    return tpc_block128_from_u64(a.lo ^ b.lo, a.hi ^ b.hi);
}

static inline tpc_block128_t tpc_block128_and(tpc_block128_t a,
                                              tpc_block128_t b)
{
    return tpc_block128_from_u64(a.lo & b.lo, a.hi & b.hi);
}

static inline uint8_t tpc_block128_lsb(tpc_block128_t b)
{
    return (uint8_t)(b.lo & 1ULL);
}

static inline tpc_block128_t tpc_block128_set_lsb(tpc_block128_t b,
                                                  uint8_t bit)
{
    uint64_t lo = (b.lo & ~1ULL) | (uint64_t)(bit & 1U);
    return tpc_block128_from_u64(lo, b.hi);
}

static inline int tpc_block128_eq(tpc_block128_t a, tpc_block128_t b)
{
    return (a.lo == b.lo) && (a.hi == b.hi);
}

static inline tpc_block128_t tpc_block128_select(uint8_t bit,
                                                 tpc_block128_t a0,
                                                 tpc_block128_t a1)
{
    uint64_t mask = -(uint64_t)(bit & 1U);
    return tpc_block128_from_u64(a0.lo ^ ((a0.lo ^ a1.lo) & mask),
                                 a0.hi ^ ((a0.hi ^ a1.hi) & mask));
}

void tpc_block128_xor_arr(tpc_block128_t *dst, const tpc_block128_t *a,
                          const tpc_block128_t *b, size_t n);

/* --- Byte-level XOR helpers --- */

void tpc_xor_bytes(uint8_t *dst, const uint8_t *a, const uint8_t *b,
                   size_t len);
void tpc_xor_bytes_inplace(uint8_t *dst, const uint8_t *src, size_t len);

/* --- Packed bit-vector helpers --- */

/* Wrap caller-provided storage `buf` of at least TPC_BITVEC_BYTES(nbits)
 * bytes. */
static inline tpc_bitvec_t tpc_bitvec_wrap(uint8_t *buf, size_t nbits)
{
    tpc_bitvec_t v;
    v.bytes = buf;
    v.nbits = nbits;
    return v;
}

/* Allocate a zero-initialized bit vector of `nbits` bits. Returns 0 or -1.
 */
int tpc_bitvec_alloc(tpc_bitvec_t *v, size_t nbits);

/* Free a bit vector allocated with tpc_bitvec_alloc. */
void tpc_bitvec_free(tpc_bitvec_t *v);

/* Set all bits (and any trailing padding bits) to zero. */
void tpc_bitvec_zero(tpc_bitvec_t *v);

/* Clear unused high bits in the final byte. */
void tpc_bitvec_mask_tail(tpc_bitvec_t *v);

static inline uint8_t tpc_bitvec_get(const tpc_bitvec_t *v, size_t idx)
{
    return (uint8_t)(((unsigned int)v->bytes[idx >> 3] >> (idx & 7U)) &
                     1U);
}

static inline void tpc_bitvec_set(tpc_bitvec_t *v, size_t idx, uint8_t bit)
{
    uint8_t mask = (uint8_t)(1U << (idx & 7U));
    if (bit & 1U) {
        v->bytes[idx >> 3] = (uint8_t)(v->bytes[idx >> 3] | mask);
    } else {
        v->bytes[idx >> 3] =
            (uint8_t)(v->bytes[idx >> 3] & (uint8_t)~mask);
    }
}

static inline void tpc_bitvec_flip(tpc_bitvec_t *v, size_t idx)
{
    v->bytes[idx >> 3] =
        (uint8_t)(v->bytes[idx >> 3] ^ (1U << (idx & 7U)));
}

/* Bitwise operations over equal-length bit vectors (aliasing permitted).
 */
void tpc_bitvec_xor(tpc_bitvec_t *dst, const tpc_bitvec_t *a,
                    const tpc_bitvec_t *b);
void tpc_bitvec_and(tpc_bitvec_t *dst, const tpc_bitvec_t *a,
                    const tpc_bitvec_t *b);
void tpc_bitvec_not(tpc_bitvec_t *dst, const tpc_bitvec_t *a);

/* Hamming weight of bits [0, v->nbits). */
size_t tpc_bitvec_popcount(const tpc_bitvec_t *v);

/* Return 1 if a and b have the same length and identical bits, 0
 * otherwise. */
int tpc_bitvec_equal(const tpc_bitvec_t *a, const tpc_bitvec_t *b);

/*
 * Pack/unpack `width` (1 <= width <= 32) low bits of `val` into `v`
 * starting at `bit_offset` (LSB first).
 */
void tpc_bitvec_pack_u32(tpc_bitvec_t *v, size_t bit_offset, uint32_t val,
                         unsigned int width);
uint32_t tpc_bitvec_unpack_u32(const tpc_bitvec_t *v, size_t bit_offset,
                               unsigned int width);

/*
 * Pack `cnt` values of `bits` bits each (1 <= bits <= 32) as consecutive
 * little-endian bit fields; the last byte is zero-padded. Writes
 * ceil(cnt * bits / 8) bytes.
 */
void tpc_pack_bits(uint8_t *out, const uint32_t *v, size_t cnt,
                   unsigned int bits);

/* Inverse of tpc_pack_bits. */
void tpc_unpack_bits(uint32_t *v, const uint8_t *in, size_t cnt,
                     unsigned int bits);

#ifdef __cplusplus
}
#endif

#endif /* TPC_BSHARE_H */
