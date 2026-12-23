/*
 * Commitments over Z_{2^n} with keys in the Galois ring
 * GR(2^n, 8) = Z_{2^n}[X] / (X^8 + X^4 + X^3 + X + 1).
 *
 * Key set E = { sum_i e_i X^i : e_i in {0, 1} } (256 elements); an
 * element e of E is identified with the byte whose bit i is e_i. All
 * values are in the base ring Z_{2^n}, so every product needed here is a
 * scalar times an element of E, computed coefficient by coefficient.
 *
 * Vector OLE per repetition t (prover P_i, verifier P_{1-i}): one GGM tree
 * with 256 leaves sd_e; the verifier holds Lambda_t in E and learns every
 * leaf except sd_{Lambda_t} through 8 oblivious transfers. Each extension
 * expands every leaf into G_e in Z_{2^n}^m and sets
 *   prover:   u_t = sum_e G_e,     M_t = - sum_e e G_e,
 *   verifier: K_t = sum_{e != Lambda_t} (Lambda_t - e) G_e,
 * so that K_t = M_t + u_t Lambda_t. A commitment to x sends
 * delta_t = x - u_t (n bits per repetition) and the verifier adds
 * delta_t Lambda_t to K_t.
 *
 * The tree is bound by a hash of every leaf, sent with the transfer
 * messages; the verifier checks the 255 leaves it reconstructs, so that a
 * prover whose messages are inconsistent is caught (an abort whose
 * probability may depend on Lambda; the abort is fatal).
 */

#include <stdlib.h>
#include <string.h>

#if defined(__AVX512BW__) && defined(__x86_64__)
#    include <immintrin.h>
#elif defined(__AVX2__) && defined(__x86_64__)
#    include <immintrin.h>
#elif defined(__aarch64__) && defined(__ARM_NEON)
#    include <arm_neon.h>
#endif

#include "internal.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif

#define DEPTH 8U
#define NOTS (TPC_MAC_REPS * DEPTH)
#define LEAF_COM 32U
#define EXPAND_CHUNK (16U * TPC_SHAKE128_RATE)

static void zeroize(void *ptr, size_t len)
{
    if (ptr != NULL && len > 0U) {
        memset(ptr, 0, len);
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
    }
}

static uint16_t nmask(const tpc_off_t *o)
{
    return (uint16_t)((1U << o->p->n) - 1U);
}

/* Children of a GGM node. */
static void ggm_expand(const tpc_off_t *o, const uint8_t seed[16],
                       uint8_t left[16], uint8_t right[16])
{
    uint8_t in[1 + 32 + 1 + 16];
    uint8_t out[32];
    in[0] = OFF_TAG_VOLE_PRG;
    memcpy(in + 1, o->pid, 32U);
    in[33] = OFF_SUB_GGM;
    memcpy(in + 34, seed, 16U);
    tpc_shake256(out, 32U, in, sizeof(in));
    memcpy(left, out, 16U);
    memcpy(right, out + 16, 16U);
}

/* Hash turning a correlated OT into a random OT. */
static void ot_hash(uint8_t out[16], const tpc_off_t *o, uint8_t sender,
                    uint32_t k, tpc_gf_t x)
{
    uint8_t in[1 + 32 + 1 + 1 + 4 + 16];
    in[0] = OFF_TAG_VOLE_HASH;
    memcpy(in + 1, o->pid, 32U);
    in[33] = OFF_SUB_OT;
    in[34] = sender;
    in[35] = (uint8_t)(k & 0xFFU);
    in[36] = (uint8_t)((k >> 8) & 0xFFU);
    in[37] = (uint8_t)((k >> 16) & 0xFFU);
    in[38] = (uint8_t)((k >> 24) & 0xFFU);
    tpc_block128_store_le(in + 39, tpc_block128_from_u64(x.lo, x.hi));
    tpc_shake256(out, 16U, in, sizeof(in));
}

/* Expand 8 GGM nodes at once using 8-way SHAKE256. */
static void ggm_expand_x8(const tpc_off_t *o,
                          const uint8_t *const seeds[8],
                          uint8_t *const out[8])
{
    uint8_t in[8][1 + 32 + 1 + 16];
    const uint8_t *in_p[8];
    unsigned int k;
    for (k = 0U; k < 8U; k++) {
        in[k][0] = OFF_TAG_VOLE_PRG;
        memcpy(in[k] + 1, o->pid, 32U);
        in[k][33] = OFF_SUB_GGM;
        memcpy(in[k] + 34, seeds[k], 16U);
        in_p[k] = in[k];
    }
    tpc_shake256x8(out, 32U, in_p, sizeof(in[0]));
}

static void leaf_hash_x8(uint8_t *const out[8], const tpc_off_t *o,
                         uint8_t prover, uint32_t t, uint32_t e0,
                         const uint8_t *leaves)
{
    uint8_t in[8][1 + 32 + 1 + 1 + 2 + 16];
    const uint8_t *in_p[8];
    unsigned int k;
    for (k = 0U; k < 8U; k++) {
        in[k][0] = OFF_TAG_VOLE_HASH;
        memcpy(in[k] + 1, o->pid, 32U);
        in[k][33] = OFF_SUB_LEAF_HASH;
        in[k][34] = prover;
        in[k][35] = (uint8_t)t;
        in[k][36] = (uint8_t)(e0 + k);
        memcpy(in[k] + 37, leaves + 16U * (size_t)(e0 + k), 16U);
        in_p[k] = in[k];
    }
    tpc_shake256x8(out, LEAF_COM, in_p, sizeof(in[0]));
}

static uint8_t *leaf_at(uint8_t *base, size_t t, size_t e)
{
    return base + (t * OFF_LEAVES + e) * 16U;
}

int off_gr_init(tpc_off_t *o)
{
    /* node[v] of the current level; 2^DEPTH nodes at the last level */
    uint8_t(*node)[16] = NULL;
    uint8_t(*sums)[DEPTH][2][16] = NULL;
    uint8_t *msg = NULL;
    uint8_t *peer = NULL;
    uint8_t choice[NOTS];
    tpc_gf128_t k0[NOTS];
    tpc_gf128_t k1[NOTS];
    tpc_gf128_t rk[NOTS];
    uint8_t flips[(NOTS + 7U) / 8U];
    uint8_t pflips[(NOTS + 7U) / 8U];
    size_t mlen = NOTS * 32U + TPC_MAC_REPS * OFF_LEAVES * LEAF_COM;
    uint8_t me = o->id;
    uint8_t pe = (uint8_t)(1U - o->id);
    size_t t;
    size_t h;
    size_t v;
    int rc = -1;

    memset(choice, 0, sizeof(choice));
    memset(k0, 0, sizeof(k0));
    memset(k1, 0, sizeof(k1));
    memset(rk, 0, sizeof(rk));
    o->leaf_p = (uint8_t *)calloc(TPC_MAC_REPS * OFF_LEAVES, 16U);
    o->leaf_v = (uint8_t *)calloc(TPC_MAC_REPS * OFF_LEAVES, 16U);
    node = calloc(OFF_LEAVES, 16U);
    sums = calloc(TPC_MAC_REPS, sizeof(*sums));
    msg = (uint8_t *)malloc(mlen);
    peer = (uint8_t *)malloc(mlen);
    if (o->leaf_p == NULL || o->leaf_v == NULL || node == NULL ||
        sums == NULL || msg == NULL || peer == NULL) {
        goto done;
    }

    /* Prover side: trees, level sums of left and right children. */
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        uint8_t *lv = leaf_at(o->leaf_p, t, 0U);
        tpc_prg_bytes(&o->prg, lv, 16U);
        for (h = 0U; h < DEPTH; h++) {
            size_t cnt = (size_t)1 << h;
            /* expand level h (in lv[0 .. cnt)) into level h + 1, in
             * place from the top so that parents are read first */
            if (cnt >= 8U) {
                for (v = cnt; v >= 8U; v -= 8U) {
                    const uint8_t *sp[8];
                    uint8_t *op[8];
                    uint8_t tmp[8][32];
                    unsigned int k;
                    size_t base = v - 8U;
                    for (k = 0U; k < 8U; k++) {
                        sp[k] = lv + 16U * (base + k);
                        op[k] = tmp[k];
                    }
                    ggm_expand_x8(o, sp, op);
                    for (k = 8U; k-- > 0U;) {
                        memcpy(lv + 16U * (2U * (base + k)), tmp[k], 32U);
                    }
                }
            } else {
                for (v = cnt; v-- > 0U;) {
                    uint8_t l[16];
                    uint8_t r[16];
                    ggm_expand(o, lv + 16U * v, l, r);
                    memcpy(lv + 16U * (2U * v), l, 16U);
                    memcpy(lv + 16U * (2U * v + 1U), r, 16U);
                }
            }
            memset(sums[t][h], 0, sizeof(sums[t][h]));
            for (v = 0U; v < 2U * cnt; v++) {
                size_t i;
                for (i = 0U; i < 16U; i++) {
                    sums[t][h][v & 1U][i] ^= lv[16U * v + i];
                }
            }
        }
    }
    /* Verifier side: Lambda. */
    tpc_prg_bytes(&o->prg, o->lambda, TPC_MAC_REPS);

    /* Independent malicious base OTs of both directions, decoupled from
     * the bit backend's global key Delta; as receiver choose the sibling
     * of the path at every level: c = 1 - (bit of Lambda). */
    if (tpc_tinyot_base_rot(o->bo, NOTS, choice, k0, k1, rk) != 0) {
        goto done;
    }
    memset(flips, 0, sizeof(flips));
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        for (h = 0U; h < DEPTH; h++) {
            size_t k = t * DEPTH + h;
            uint8_t lb =
                (uint8_t)((o->lambda[t] >> (DEPTH - 1U - h)) & 1U);
            uint8_t c = (uint8_t)(1U ^ lb);
            uint8_t f = (uint8_t)(c ^ choice[k]);
            flips[k >> 3] = (uint8_t)(flips[k >> 3] | (f << (k & 7U)));
        }
    }
    if (off_exchange(o, flips, sizeof(flips), pflips, sizeof(pflips)) !=
        0) {
        goto done;
    }
    /* As sender: y_b = sum_b xor H(K_{b xor f}). */
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        for (h = 0U; h < DEPTH; h++) {
            size_t k = t * DEPTH + h;
            uint8_t f = off_getbit(pflips, k);
            tpc_gf_t key0 = gf_load(&k0[k]);
            tpc_gf_t key1 = gf_load(&k1[k]);
            tpc_gf_t kdiff = tpc_gf_xor(key0, key1);
            unsigned int b;
            for (b = 0U; b < 2U; b++) {
                uint8_t pad[16];
                size_t i;
                ot_hash(pad, o, me, (uint32_t)k,
                        tpc_gf_xor(key0, tpc_gf_sel(b ^ f, kdiff)));
                for (i = 0U; i < 16U; i++) {
                    msg[k * 32U + b * 16U + i] =
                        (uint8_t)(sums[t][h][b][i] ^ pad[i]);
                }
                zeroize(pad, sizeof(pad));
            }
        }
        for (v = 0U; v < OFF_LEAVES; v += 8U) {
            uint8_t *op[8];
            unsigned int k;
            for (k = 0U; k < 8U; k++) {
                op[k] =
                    msg + NOTS * 32U + (t * OFF_LEAVES + v + k) * LEAF_COM;
            }
            leaf_hash_x8(op, o, me, (uint32_t)t, (uint32_t)v,
                         leaf_at(o->leaf_p, t, 0U));
        }
    }
    if (off_exchange(o, msg, mlen, peer, mlen) != 0) {
        goto done;
    }

    /* As receiver: rebuild every leaf of the peer's trees but
     * Lambda_t, level by level, and check the leaf hashes. */
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        uint8_t *lv = leaf_at(o->leaf_v, t, 0U);
        size_t path = 0U;
        memset(lv, 0, OFF_LEAVES * 16U);
        for (h = 0U; h < DEPTH; h++) {
            size_t k = t * DEPTH + h;
            size_t cnt = (size_t)1 << h;
            uint8_t lb =
                (uint8_t)((o->lambda[t] >> (DEPTH - 1U - h)) & 1U);
            uint8_t c = (uint8_t)(1U ^ lb);
            uint8_t pad[16];
            uint8_t sib[16];
            size_t sibling;
            size_t i;
            /* expand the known nodes of level h (all but `path`) */
            if (h == 0U) {
                /* the root is unknown: level 1 comes from the OT */
                memset(lv, 0, 32U);
            } else if (cnt >= 8U) {
                for (v = cnt; v >= 8U; v -= 8U) {
                    const uint8_t *sp[8];
                    uint8_t *op[8];
                    uint8_t tmp[8][32];
                    unsigned int j;
                    size_t base = v - 8U;
                    for (j = 0U; j < 8U; j++) {
                        sp[j] = lv + 16U * (base + j);
                        op[j] = tmp[j];
                    }
                    ggm_expand_x8(o, sp, op);
                    for (j = 8U; j-- > 0U;) {
                        if (base + j == path) {
                            memset(lv + 16U * (2U * (base + j)), 0, 32U);
                        } else {
                            memcpy(lv + 16U * (2U * (base + j)), tmp[j],
                                   32U);
                        }
                    }
                }
            } else {
                for (v = cnt; v-- > 0U;) {
                    uint8_t l[16];
                    uint8_t r[16];
                    if (v == path) {
                        memset(lv + 16U * (2U * v), 0, 32U);
                        continue;
                    }
                    ggm_expand(o, lv + 16U * v, l, r);
                    memcpy(lv + 16U * (2U * v), l, 16U);
                    memcpy(lv + 16U * (2U * v + 1U), r, 16U);
                }
            }
            ot_hash(pad, o, pe, (uint32_t)k, gf_load(&rk[k]));
            for (i = 0U; i < 16U; i++) {
                sib[i] = (uint8_t)(peer[k * 32U + c * 16U + i] ^ pad[i]);
            }
            zeroize(pad, sizeof(pad));
            sibling = 2U * path + c;
            /* node(sibling) = sum_c xor (all other nodes with bit c) */
            for (v = c; v < 2U * cnt; v += 2U) {
                if (v != sibling) {
                    for (i = 0U; i < 16U; i++) {
                        sib[i] ^= lv[16U * v + i];
                    }
                }
            }
            memcpy(lv + 16U * sibling, sib, 16U);
            path = 2U * path + lb;
        }
        for (v = 0U; v < OFF_LEAVES; v += 8U) {
            uint8_t hc[8][LEAF_COM];
            uint8_t *op[8];
            unsigned int k;
            for (k = 0U; k < 8U; k++) {
                op[k] = hc[k];
            }
            leaf_hash_x8(op, o, pe, (uint32_t)t, (uint32_t)v, lv);
            for (k = 0U; k < 8U; k++) {
                if (v + k == o->lambda[t]) {
                    continue;
                }
                if (memcmp(hc[k],
                           peer + NOTS * 32U +
                               (t * OFF_LEAVES + v + k) * LEAF_COM,
                           LEAF_COM) != 0) {
                    goto done;
                }
            }
        }
        memset(lv + 16U * o->lambda[t], 0, 16U);
    }
    rc = 0;
done:
    zeroize(choice, sizeof(choice));
    zeroize(k0, sizeof(k0));
    zeroize(k1, sizeof(k1));
    zeroize(rk, sizeof(rk));
    free(node);
    if (sums != NULL) {
        zeroize(sums, TPC_MAC_REPS * sizeof(*sums));
        free(sums);
    }
    free(msg);
    free(peer);
    if (rc != 0) {
        o->dead = 1;
    }
    return rc;
}

/*
 * Accumulate one contiguous chunk of 8 leaves (e = base .. base + 7)
 * into acc[woff .. woff + cnt) and acc_bits[0..7][woff .. woff + cnt).
 * Any skipped leaf has already been zeroed in gbuf.
 */
static void accum8_chunk(uint16_t *acc, uint16_t *acc_bits, size_t m,
                         size_t woff, size_t cnt,
                         uint8_t gbuf[8][EXPAND_CHUNK], unsigned int base)
{
    uint16_t *a = acc + woff;
    uint16_t *ab0 = acc_bits + woff;
    uint16_t *ab1 = acc_bits + m + woff;
    uint16_t *ab2 = acc_bits + 2U * m + woff;
    uint16_t *hi[5];
    unsigned int nhi = 0U;
    unsigned int i;
    size_t j = 0U;

    for (i = 3U; i < TPC_GR_DEG; i++) {
        if ((base >> i) & 1U) {
            hi[nhi++] = acc_bits + (size_t)i * m + woff;
        }
    }

#if defined(__AVX512BW__) && defined(__x86_64__)
    for (; j + 32U <= cnt; j += 32U) {
        const size_t bo = j * 2U;
        const __m512i g0 =
            _mm512_loadu_si512((const void *)(gbuf[0] + bo));
        const __m512i g1 =
            _mm512_loadu_si512((const void *)(gbuf[1] + bo));
        const __m512i g2 =
            _mm512_loadu_si512((const void *)(gbuf[2] + bo));
        const __m512i g3 =
            _mm512_loadu_si512((const void *)(gbuf[3] + bo));
        const __m512i g4 =
            _mm512_loadu_si512((const void *)(gbuf[4] + bo));
        const __m512i g5 =
            _mm512_loadu_si512((const void *)(gbuf[5] + bo));
        const __m512i g6 =
            _mm512_loadu_si512((const void *)(gbuf[6] + bo));
        const __m512i g7 =
            _mm512_loadu_si512((const void *)(gbuf[7] + bo));
        const __m512i p01 = _mm512_add_epi16(g0, g1);
        const __m512i p23 = _mm512_add_epi16(g2, g3);
        const __m512i p45 = _mm512_add_epi16(g4, g5);
        const __m512i p67 = _mm512_add_epi16(g6, g7);
        const __m512i q03 = _mm512_add_epi16(p01, p23);
        const __m512i q47 = _mm512_add_epi16(p45, p67);
        const __m512i s = _mm512_add_epi16(q03, q47);
        const __m512i b0 = _mm512_add_epi16(_mm512_add_epi16(g1, g3),
                                            _mm512_add_epi16(g5, g7));
        const __m512i b1 = _mm512_add_epi16(p23, p67);
        _mm512_storeu_si512(
            (void *)(a + j),
            _mm512_add_epi16(_mm512_loadu_si512(a + j), s));
        _mm512_storeu_si512(
            (void *)(ab0 + j),
            _mm512_add_epi16(_mm512_loadu_si512(ab0 + j), b0));
        _mm512_storeu_si512(
            (void *)(ab1 + j),
            _mm512_add_epi16(_mm512_loadu_si512(ab1 + j), b1));
        _mm512_storeu_si512(
            (void *)(ab2 + j),
            _mm512_add_epi16(_mm512_loadu_si512(ab2 + j), q47));
        for (i = 0U; i < nhi; i++) {
            _mm512_storeu_si512(
                (void *)(hi[i] + j),
                _mm512_add_epi16(_mm512_loadu_si512(hi[i] + j), s));
        }
    }
#elif defined(__AVX2__) && defined(__x86_64__)
    for (; j + 16U <= cnt; j += 16U) {
        const size_t bo = j * 2U;
        const __m256i g0 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[0] + bo));
        const __m256i g1 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[1] + bo));
        const __m256i g2 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[2] + bo));
        const __m256i g3 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[3] + bo));
        const __m256i g4 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[4] + bo));
        const __m256i g5 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[5] + bo));
        const __m256i g6 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[6] + bo));
        const __m256i g7 = _mm256_loadu_si256(
            (const __m256i *)(const void *)(gbuf[7] + bo));
        const __m256i p01 = _mm256_add_epi16(g0, g1);
        const __m256i p23 = _mm256_add_epi16(g2, g3);
        const __m256i p45 = _mm256_add_epi16(g4, g5);
        const __m256i p67 = _mm256_add_epi16(g6, g7);
        const __m256i q03 = _mm256_add_epi16(p01, p23);
        const __m256i q47 = _mm256_add_epi16(p45, p67);
        const __m256i s = _mm256_add_epi16(q03, q47);
        const __m256i b0 = _mm256_add_epi16(_mm256_add_epi16(g1, g3),
                                            _mm256_add_epi16(g5, g7));
        const __m256i b1 = _mm256_add_epi16(p23, p67);
        _mm256_storeu_si256(
            (__m256i *)(void *)(a + j),
            _mm256_add_epi16(
                _mm256_loadu_si256((const __m256i *)(const void *)(a + j)),
                s));
        _mm256_storeu_si256(
            (__m256i *)(void *)(ab0 + j),
            _mm256_add_epi16(_mm256_loadu_si256(
                                 (const __m256i *)(const void *)(ab0 + j)),
                             b0));
        _mm256_storeu_si256(
            (__m256i *)(void *)(ab1 + j),
            _mm256_add_epi16(_mm256_loadu_si256(
                                 (const __m256i *)(const void *)(ab1 + j)),
                             b1));
        _mm256_storeu_si256(
            (__m256i *)(void *)(ab2 + j),
            _mm256_add_epi16(_mm256_loadu_si256(
                                 (const __m256i *)(const void *)(ab2 + j)),
                             q47));
        for (i = 0U; i < nhi; i++) {
            _mm256_storeu_si256(
                (__m256i *)(void *)(hi[i] + j),
                _mm256_add_epi16(
                    _mm256_loadu_si256(
                        (const __m256i *)(const void *)(hi[i] + j)),
                    s));
        }
    }
#elif defined(__aarch64__) && defined(__ARM_NEON) && defined(__AARCH64EL__)
    for (; j + 8U <= cnt; j += 8U) {
        const size_t bo = j * 2U;
        const uint16x8_t g0 = vreinterpretq_u16_u8(vld1q_u8(gbuf[0] + bo));
        const uint16x8_t g1 = vreinterpretq_u16_u8(vld1q_u8(gbuf[1] + bo));
        const uint16x8_t g2 = vreinterpretq_u16_u8(vld1q_u8(gbuf[2] + bo));
        const uint16x8_t g3 = vreinterpretq_u16_u8(vld1q_u8(gbuf[3] + bo));
        const uint16x8_t g4 = vreinterpretq_u16_u8(vld1q_u8(gbuf[4] + bo));
        const uint16x8_t g5 = vreinterpretq_u16_u8(vld1q_u8(gbuf[5] + bo));
        const uint16x8_t g6 = vreinterpretq_u16_u8(vld1q_u8(gbuf[6] + bo));
        const uint16x8_t g7 = vreinterpretq_u16_u8(vld1q_u8(gbuf[7] + bo));
        const uint16x8_t p01 = vaddq_u16(g0, g1);
        const uint16x8_t p23 = vaddq_u16(g2, g3);
        const uint16x8_t p45 = vaddq_u16(g4, g5);
        const uint16x8_t p67 = vaddq_u16(g6, g7);
        const uint16x8_t q03 = vaddq_u16(p01, p23);
        const uint16x8_t q47 = vaddq_u16(p45, p67);
        const uint16x8_t s = vaddq_u16(q03, q47);
        const uint16x8_t b0 =
            vaddq_u16(vaddq_u16(g1, g3), vaddq_u16(g5, g7));
        const uint16x8_t b1 = vaddq_u16(p23, p67);
        vst1q_u16(a + j, vaddq_u16(vld1q_u16(a + j), s));
        vst1q_u16(ab0 + j, vaddq_u16(vld1q_u16(ab0 + j), b0));
        vst1q_u16(ab1 + j, vaddq_u16(vld1q_u16(ab1 + j), b1));
        vst1q_u16(ab2 + j, vaddq_u16(vld1q_u16(ab2 + j), q47));
        for (i = 0U; i < nhi; i++) {
            vst1q_u16(hi[i] + j, vaddq_u16(vld1q_u16(hi[i] + j), s));
        }
    }
#endif
    for (; j < cnt; j++) {
        const size_t bo = j * 2U;
        uint16_t v[8];
        uint16_t p01;
        uint16_t p23;
        uint16_t p45;
        uint16_t p67;
        uint16_t q03;
        uint16_t q47;
        uint16_t s;
        uint16_t b0;
        uint16_t b1;
        unsigned int k;
        for (k = 0U; k < 8U; k++) {
            memcpy(&v[k], gbuf[k] + bo, sizeof(uint16_t));
        }
        p01 = (uint16_t)(v[0] + v[1]);
        p23 = (uint16_t)(v[2] + v[3]);
        p45 = (uint16_t)(v[4] + v[5]);
        p67 = (uint16_t)(v[6] + v[7]);
        q03 = (uint16_t)(p01 + p23);
        q47 = (uint16_t)(p45 + p67);
        s = (uint16_t)(q03 + q47);
        b0 = (uint16_t)((v[1] + v[3]) + (v[5] + v[7]));
        b1 = (uint16_t)(p23 + p67);
        a[j] = (uint16_t)(a[j] + s);
        ab0[j] = (uint16_t)(ab0[j] + b0);
        ab1[j] = (uint16_t)(ab1[j] + b1);
        ab2[j] = (uint16_t)(ab2[j] + q47);
        for (i = 0U; i < nhi; i++) {
            hi[i][j] = (uint16_t)(hi[i][j] + s);
        }
    }
}

/*
 * Expand the leaves of one repetition for the extension with counter ctr:
 * acc[j] = sum_e G_e[j], acc_bits[i][j] = sum_{e with bit i} G_e[j], over
 * the leaves e != skip (skip = 256 for none).
 */
static inline void fill_gr_leaf_seed_hdr(uint8_t in[60],
                                         const uint8_t pid[32],
                                         uint8_t prover, uint8_t rep,
                                         uint64_t ctr)
{
    unsigned int i;
    in[0] = OFF_TAG_VOLE_PRG;
    memcpy(in + 1, pid, 32U);
    in[33] = OFF_SUB_LEAF_EXPAND;
    in[50] = prover;
    in[51] = rep;
    for (i = 0U; i < 8U; i++) {
        in[52 + i] = (uint8_t)((ctr >> (8U * i)) & 0xFFU);
    }
}

static void expand_rep(const tpc_off_t *o, const uint8_t *leaves,
                       uint8_t prover, uint32_t t, uint64_t ctr, size_t m,
                       unsigned int skip, uint16_t *acc,
                       uint16_t *acc_bits)
{
    const size_t total_bytes = m * sizeof(uint16_t);
    uint8_t in[8][1 + 32 + 1 + 16 + 1 + 1 + 8];
    const uint8_t *in_p[8];
    uint8_t seeds[8][32];
    uint8_t *seed_p[8];
    uint8_t exp_in[8][TPC_PRG_SEED_BYTES + 1U];
    const uint8_t *exp_in_p[8];
    uint8_t gbuf[8][EXPAND_CHUNK];
    uint8_t *gbuf_p[8];
    unsigned int base;
    unsigned int k;

    memset(acc, 0, total_bytes);
    memset(acc_bits, 0, TPC_GR_DEG * total_bytes);

    for (k = 0U; k < 8U; k++) {
        fill_gr_leaf_seed_hdr(in[k], o->pid, prover, (uint8_t)t, ctr);
        in_p[k] = in[k];
        seed_p[k] = seeds[k];
        exp_in_p[k] = exp_in[k];
        gbuf_p[k] = gbuf[k];
    }

    for (base = 0U; base < OFF_LEAVES; base += 8U) {
        unsigned int lane;
        for (k = 0U; k < 8U; k++) {
            memcpy(in[k] + 34, leaves + 16U * (size_t)(base + k), 16U);
        }
        tpc_shake256x8(seed_p, 32U, in_p, sizeof(in[0]));
        for (k = 0U; k < 8U; k++) {
            memcpy(exp_in[k], seeds[k], TPC_PRG_SEED_BYTES);
        }
        for (lane = 0U; lane < 4U; lane++) {
            tpc_shake128x8_t st;
            size_t round;
            if ((size_t)lane * EXPAND_CHUNK >= total_bytes) {
                break;
            }
            for (k = 0U; k < 8U; k++) {
                exp_in[k][TPC_PRG_SEED_BYTES] = (uint8_t)lane;
            }
            tpc_shake128x8_absorb_once(&st, exp_in_p, sizeof(exp_in[0]));
            for (round = 0U;; round++) {
                size_t boff = (round * 4U + lane) * EXPAND_CHUNK;
                size_t cbytes;
                size_t nblk;
                if (boff >= total_bytes) {
                    break;
                }
                cbytes = total_bytes - boff;
                if (cbytes > EXPAND_CHUNK) {
                    cbytes = EXPAND_CHUNK;
                }
                nblk =
                    (cbytes + TPC_SHAKE128_RATE - 1U) / TPC_SHAKE128_RATE;
                tpc_shake128x8_squeezeblocks(gbuf_p, nblk, &st);
                if (skip >= base && skip < base + 8U) {
                    memset(gbuf[skip - base], 0, cbytes);
                }
                accum8_chunk(acc, acc_bits, m, boff / 2U, cbytes / 2U,
                             gbuf, base);
            }
            tpc_shake128x8_release(&st);
        }
    }
    memset(seeds, 0, sizeof(seeds));
    memset(gbuf, 0, sizeof(gbuf));
}

static void pack_u16(uint8_t *out, const uint16_t *v, size_t cnt,
                     unsigned int bits)
{
    const uint64_t mask =
        (bits == 16U) ? 0xFFFFU : (((uint64_t)1U << bits) - 1U);
    uint64_t acc = 0U;
    unsigned int fill = 0U;
    size_t pos = 0U;
    size_t k;
    for (k = 0U; k < cnt; k++) {
        acc |= ((uint64_t)v[k] & mask) << fill;
        fill += bits;
        while (fill >= 8U) {
            out[pos++] = (uint8_t)(acc & 0xFFU);
            acc >>= 8;
            fill -= 8U;
        }
    }
    if (fill > 0U) {
        out[pos] = (uint8_t)(acc & 0xFFU);
    }
}

static void unpack_u16(uint16_t *v, const uint8_t *in, size_t cnt,
                       unsigned int bits)
{
    const size_t nbytes = (cnt * bits + 7U) / 8U;
    const uint16_t mask =
        (bits == 16U) ? 0xFFFFU : (uint16_t)((1U << bits) - 1U);
    uint64_t acc = 0U;
    unsigned int avail = 0U;
    size_t pos = 0U;
    size_t k;
    for (k = 0U; k < cnt; k++) {
        while (avail < bits && pos < nbytes) {
            acc |= (uint64_t)in[pos++] << avail;
            avail += 8U;
        }
        v[k] = (uint16_t)(acc & mask);
        acc >>= bits;
        avail -= bits;
    }
}

int off_gr_commit(tpc_off_t *o, size_t m, const uint16_t *x, uint16_t *mac,
                  uint16_t *key)
{
    const unsigned int n = o->p->n;
    const uint16_t msk = nmask(o);
    size_t plen = (TPC_MAC_REPS * m * n + 7U) / 8U;
    uint16_t *acc = (uint16_t *)malloc(m * sizeof(uint16_t));
    uint16_t *accb = (uint16_t *)malloc(TPC_GR_DEG * m * sizeof(uint16_t));
    uint16_t *dl = (uint16_t *)malloc(TPC_MAC_REPS * m * sizeof(uint16_t));
    uint8_t *sb = (uint8_t *)malloc(plen + 1U);
    uint8_t *rb = (uint8_t *)malloc(plen + 1U);
    uint64_t ctr = o->ext_ctr++;
#ifdef TPC_TESTING
    size_t fv = (size_t)-1;
    size_t fb = (size_t)-1;
#endif
    size_t t;
    size_t j;
    unsigned int i;
    int rc = -1;
    if (acc == NULL || accb == NULL || dl == NULL || sb == NULL ||
        rb == NULL) {
        goto done;
    }
#ifdef TPC_TESTING
    if (off_fault(o, TPC_OFF_FAULT_COMMIT_VALUE, &fv)) {
        fv %= m;
    }
    if (off_fault(o, TPC_OFF_FAULT_COMMIT, &fb)) {
        fb %= m;
    }
#endif
    /* Prover: u_t, M_t; corrections delta_t = x - u_t. */
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        expand_rep(o, leaf_at(o->leaf_p, t, 0U), o->id, (uint32_t)t, ctr,
                   m, OFF_LEAVES, acc, accb);
        for (j = 0U; j < m; j++) {
#ifdef TPC_TESTING
            uint16_t xv = (uint16_t)(x[j] + (j == fv ? 1U : 0U));
#else
            uint16_t xv = x[j];
#endif
            uint16_t *mt = mac + (t * m + j) * TPC_GR_DEG;
            dl[t * m + j] = (uint16_t)((xv - acc[j]) & msk);
#ifdef TPC_TESTING
            if (t == 0U && j == fb) {
                dl[t * m + j] = (uint16_t)(dl[t * m + j] ^ 1U);
            }
#endif
            for (i = 0U; i < TPC_GR_DEG; i++) {
                mt[i] = (uint16_t)((0U - accb[(size_t)i * m + j]) & msk);
            }
        }
    }
    pack_u16(sb, dl, TPC_MAC_REPS * m, n);
    if (off_exchange(o, sb, plen, rb, plen) != 0) {
        goto done;
    }
    unpack_u16(dl, rb, TPC_MAC_REPS * m, n);
    /* Verifier: K_t = Lambda_t S' - S'_bits + delta_t Lambda_t. */
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        unsigned int lam = o->lambda[t];
        expand_rep(o, leaf_at(o->leaf_v, t, 0U), (uint8_t)(1U - o->id),
                   (uint32_t)t, ctr, m, lam, acc, accb);
        for (j = 0U; j < m; j++) {
            uint16_t *kt = key + (t * m + j) * TPC_GR_DEG;
            uint16_t s = (uint16_t)(acc[j] + dl[t * m + j]);
            for (i = 0U; i < TPC_GR_DEG; i++) {
                uint16_t li = (uint16_t)((lam >> i) & 1U);
                kt[i] =
                    (uint16_t)((li * s - accb[(size_t)i * m + j]) & msk);
            }
        }
    }
    rc = 0;
done:
    free(acc);
    free(accb);
    free(dl);
    free(sb);
    free(rb);
    return rc;
}

#ifdef TPC_TESTING
void tpc_test_off_gr_ggm(uint8_t out[32], const uint8_t pid[32],
                         const uint8_t seed[16])
{
    tpc_off_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.pid, pid, 32U);
    ggm_expand(&tmp, seed, out, out + 16);
}

void tpc_test_off_gr_leaf_seed(uint8_t out[32], const uint8_t pid[32],
                               const uint8_t leaf[16], uint8_t prover,
                               uint8_t rep, uint64_t ctr)
{
    uint8_t in[60];
    fill_gr_leaf_seed_hdr(in, pid, prover, rep, ctr);
    memcpy(in + 34, leaf, 16U);
    tpc_shake256(out, 32U, in, sizeof(in));
}

void tpc_test_off_gr_ot_hash(uint8_t out[16], const uint8_t pid[32],
                             uint8_t sender, uint32_t k,
                             const uint8_t x_le[16])
{
    tpc_off_t tmp;
    tpc_block128_t b = tpc_block128_load_le(x_le);
    tpc_gf_t x;
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.pid, pid, 32U);
    x.lo = b.lo;
    x.hi = b.hi;
    ot_hash(out, &tmp, sender, k, x);
}

void tpc_test_off_gr_leaf_hash(uint8_t out[32], const uint8_t pid[32],
                               uint8_t prover, uint8_t rep, uint8_t idx,
                               const uint8_t leaf[16])
{
    tpc_off_t tmp;
    uint8_t leaves[OFF_LEAVES * 16U];
    uint8_t outs[8][LEAF_COM];
    uint8_t *out_p[8];
    uint32_t e0 = (uint32_t)(idx & ~7U);
    unsigned int k;

    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.pid, pid, 32U);
    memset(leaves, 0, sizeof(leaves));
    memcpy(leaves + 16U * (size_t)idx, leaf, 16U);
    for (k = 0U; k < 8U; k++) {
        out_p[k] = outs[k];
    }
    leaf_hash_x8(out_p, &tmp, prover, (uint32_t)rep, e0, leaves);
    memcpy(out, outs[idx & 7U], LEAF_COM);
}
#endif /* TPC_TESTING */

#ifdef TPC_SIMD_TEST_HARNESS
void tpc_test_grcom_accum8_chunk(uint16_t *acc, uint16_t *acc_bits,
                                 size_t m, size_t woff, size_t cnt,
                                 uint8_t gbuf[8][16U * TPC_SHAKE128_RATE],
                                 unsigned int base)
{
    accum8_chunk(acc, acc_bits, m, woff, cnt, gbuf, base);
}
#endif
