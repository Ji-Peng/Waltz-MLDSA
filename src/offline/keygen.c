/*
 * Distributed two-party ML-DSA key generation using the key-generation
 * Boolean circuit C_kg:
 *   1. rho := Coin(kg) (32-byte coin seed directly); A = ExpandA(rho).
 *   2. Batched rejection sampling through c_kg_keygen until G = (l + k) N
 *      valid secret coefficients are collected; every flag(R_q) must be 0.
 *   3. Commitments and consistency proofs over both Z_{2^n} (GR(2^n, 8))
 *      and Z_q (E_q = {0..255}, tau_q = 9, T_q = 68, range flag on masks
 * and 45-AND SUBQ chain), bound to the exact C_kg wires.
 *   4. Bound opening of t^i = A s1^i + s2^i mod q from [s^i]_q;
 *      t = t^0 + t^1 mod q, (t1, t0) = Power2Round(t), pk = (rho, t1),
 *      tr = H(pk, 64).
 */

#include <stdlib.h>
#include <string.h>

#include "bshare.h"
#include "fips204.h"
#include "internal.h"
#include "oracle.h"
#include "poly.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif

#define Z23_BITS 23U
#define ZQ_DEPTH 8U
#define ZQ_REPS TPC_MAC_REPS
#define ZQ_NOTS (ZQ_REPS * ZQ_DEPTH)
#define ZQ_LEAF_COM 32U
#define ZQ_LINK_CHECKS TPC_OFF_LINK_CHECKS

/* Sub-labels for Z_q sVOLE, separated from GR(2^n, 8) sVOLE sub-labels. */
#define OFF_SUB_GGM_Q 0x02U
#define OFF_SUB_LEAF_EXPAND_Q 0x03U
#define OFF_SUB_OT_Q 0x02U
#define OFF_SUB_LEAF_HASH_Q 0x03U

typedef struct {
    uint8_t lambda[ZQ_REPS];
    uint8_t *leaf_p;
    uint8_t *leaf_v;
    uint64_t ext_ctr;
} zq_vole_t;

/* ----------------------------------------------------- small helpers --
 */

static const char *kg_level_subdir(tpc_level_t level)
{
    switch (level) {
        case TPC_LEVEL_44:
            return "mldsa44";
        case TPC_LEVEL_65:
            return "mldsa65";
        case TPC_LEVEL_87:
            return "mldsa87";
        default:
            return NULL;
    }
}

static void write_bits_le(uint8_t *dst, uint32_t v, unsigned int width)
{
    unsigned int b;
    for (b = 0U; b < width; b++) {
        dst[b] = (uint8_t)((v >> b) & 1U);
    }
}

static uint32_t read_bits_le(const uint8_t *src, unsigned int width)
{
    uint32_t v = 0U;
    unsigned int b;
    for (b = 0U; b < width; b++) {
        v |= ((uint32_t)(src[b] & 1U)) << b;
    }
    return v;
}

static void copy_abit(tpc_abits_t *dst, size_t di, const tpc_abits_t *src,
                      size_t si)
{
    dst->bit[di] = src->bit[si];
    dst->mac[di] = src->mac[si];
    dst->key[di] = src->key[si];
}

static void store_gf(uint8_t *o, tpc_gf_t v)
{
    tpc_block128_store_le(o, tpc_block128_from_u64(v.lo, v.hi));
}

static tpc_gf_t load_gf(const uint8_t *in)
{
    tpc_block128_t b = tpc_block128_load_le(in);
    tpc_gf_t r;
    r.lo = b.lo;
    r.hi = b.hi;
    return r;
}

/* H_mac over Z_q elements serialized as little-endian u32. */
static void oracle_mac_zq(uint8_t out[TPC_HASH_BYTES], const uint8_t *ctx,
                          size_t ctxlen, uint8_t sender,
                          const uint32_t *elems, size_t nelems)
{
    tpc_shake256_t st;
    uint8_t tag = TPC_TAG_MAC;
    uint8_t buf[256 * 4];
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, &tag, 1U);
    tpc_shake256_absorb(&st, ctx, ctxlen);
    tpc_shake256_absorb(&st, &sender, 1U);
    while (nelems > 0U) {
        size_t c = nelems < 256U ? nelems : 256U;
        size_t i;
        for (i = 0U; i < c; i++) {
            uint32_t v = elems[i];
            buf[4U * i] = (uint8_t)(v & 0xFFU);
            buf[4U * i + 1U] = (uint8_t)((v >> 8) & 0xFFU);
            buf[4U * i + 2U] = (uint8_t)((v >> 16) & 0xFFU);
            buf[4U * i + 3U] = (uint8_t)((v >> 24) & 0xFFU);
        }
        tpc_shake256_absorb(&st, buf, 4U * c);
        elems += c;
        nelems -= c;
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, TPC_HASH_BYTES);
    tpc_shake256_release(&st);
}

/* FIPS 204 Algorithm 35: Power2Round for canonical r in [0, q). */
static void power2round(int32_t r, int32_t *r1, int32_t *r0)
{
    int32_t lo = r & ((1 << TPC_MLDSA_D) - 1);
    if (lo > (1 << (TPC_MLDSA_D - 1U))) {
        lo -= (1 << TPC_MLDSA_D);
    }
    *r0 = lo;
    *r1 = (r - lo) >> TPC_MLDSA_D;
}

/* ---------------------------------------------------------- Z_q sVOLE --
 */

static void zq_ggm_expand(const tpc_off_t *o, const uint8_t seed[16],
                          uint8_t left[16], uint8_t right[16])
{
    uint8_t in[1 + 32 + 1 + 16];
    uint8_t out[32];
    in[0] = OFF_TAG_VOLE_PRG;
    memcpy(in + 1, o->pid, 32U);
    in[33] = OFF_SUB_GGM_Q;
    memcpy(in + 34, seed, 16U);
    tpc_shake256(out, 32U, in, sizeof(in));
    memcpy(left, out, 16U);
    memcpy(right, out + 16, 16U);
}

static void zq_ot_hash(uint8_t out[16], const tpc_off_t *o, uint8_t sender,
                       uint32_t k, tpc_gf_t x)
{
    uint8_t in[1 + 32 + 1 + 1 + 4 + 16];
    in[0] = OFF_TAG_VOLE_HASH;
    memcpy(in + 1, o->pid, 32U);
    in[33] = OFF_SUB_OT_Q;
    in[34] = sender;
    in[35] = (uint8_t)(k & 0xFFU);
    in[36] = (uint8_t)((k >> 8) & 0xFFU);
    in[37] = (uint8_t)((k >> 16) & 0xFFU);
    in[38] = (uint8_t)((k >> 24) & 0xFFU);
    tpc_block128_store_le(in + 39, tpc_block128_from_u64(x.lo, x.hi));
    tpc_shake256(out, 16U, in, sizeof(in));
}

static void zq_leaf_hash(uint8_t out[ZQ_LEAF_COM], const tpc_off_t *o,
                         uint8_t prover, uint32_t t, uint32_t e,
                         const uint8_t sd[16])
{
    uint8_t in[1 + 32 + 1 + 1 + 2 + 16];
    in[0] = OFF_TAG_VOLE_HASH;
    memcpy(in + 1, o->pid, 32U);
    in[33] = OFF_SUB_LEAF_HASH_Q;
    in[34] = prover;
    in[35] = (uint8_t)t;
    in[36] = (uint8_t)e;
    memcpy(in + 37, sd, 16U);
    tpc_shake256(out, ZQ_LEAF_COM, in, sizeof(in));
}

static uint8_t *zq_leaf_at(uint8_t *base, size_t t, size_t e)
{
    return base + (t * OFF_LEAVES + e) * 16U;
}

static void zq_vole_release(zq_vole_t *v)
{
    if (v == NULL) {
        return;
    }
    if (v->leaf_p != NULL) {
        off_zeroize(v->leaf_p, ZQ_REPS * OFF_LEAVES * 16U);
        free(v->leaf_p);
    }
    if (v->leaf_v != NULL) {
        off_zeroize(v->leaf_v, ZQ_REPS * OFF_LEAVES * 16U);
        free(v->leaf_v);
    }
    off_zeroize(v, sizeof(*v));
}

static int zq_vole_init(tpc_off_t *o, zq_vole_t *v)
{
    uint8_t(*sums)[ZQ_DEPTH][2][16] = NULL;
    uint8_t *msg = NULL;
    uint8_t *peer = NULL;
    uint8_t choice[ZQ_NOTS];
    tpc_gf128_t k0[ZQ_NOTS];
    tpc_gf128_t k1[ZQ_NOTS];
    tpc_gf128_t rk[ZQ_NOTS];
    uint8_t flips[(ZQ_NOTS + 7U) / 8U];
    uint8_t pflips[(ZQ_NOTS + 7U) / 8U];
    size_t mlen = ZQ_NOTS * 32U + ZQ_REPS * OFF_LEAVES * ZQ_LEAF_COM;
    uint8_t me = o->id;
    uint8_t pe = (uint8_t)(1U - o->id);
    size_t t;
    size_t h;
    size_t idx;
    int rc = -1;

    memset(v, 0, sizeof(*v));
    memset(choice, 0, sizeof(choice));
    memset(k0, 0, sizeof(k0));
    memset(k1, 0, sizeof(k1));
    memset(rk, 0, sizeof(rk));
    v->leaf_p = (uint8_t *)calloc(ZQ_REPS * OFF_LEAVES, 16U);
    v->leaf_v = (uint8_t *)calloc(ZQ_REPS * OFF_LEAVES, 16U);
    sums = calloc(ZQ_REPS, sizeof(*sums));
    msg = (uint8_t *)malloc(mlen);
    peer = (uint8_t *)malloc(mlen);
    if (v->leaf_p == NULL || v->leaf_v == NULL || sums == NULL ||
        msg == NULL || peer == NULL) {
        goto done;
    }

    for (t = 0U; t < ZQ_REPS; t++) {
        uint8_t *lv = zq_leaf_at(v->leaf_p, t, 0U);
        tpc_prg_bytes(&o->prg, lv, 16U);
        for (h = 0U; h < ZQ_DEPTH; h++) {
            size_t cnt = (size_t)1 << h;
            for (idx = cnt; idx-- > 0U;) {
                uint8_t l[16];
                uint8_t r[16];
                zq_ggm_expand(o, lv + 16U * idx, l, r);
                memcpy(lv + 16U * (2U * idx), l, 16U);
                memcpy(lv + 16U * (2U * idx + 1U), r, 16U);
            }
            memset(sums[t][h], 0, sizeof(sums[t][h]));
            for (idx = 0U; idx < 2U * cnt; idx++) {
                size_t i;
                for (i = 0U; i < 16U; i++) {
                    sums[t][h][idx & 1U][i] ^= lv[16U * idx + i];
                }
            }
        }
    }
    tpc_prg_bytes(&o->prg, v->lambda, ZQ_REPS);

    /* Independent malicious base OTs of both directions, decoupled from
     * the bit backend's global key Delta; as receiver choose the sibling
     * of the path at every level: c = 1 - (bit of Lambda). */
    if (tpc_tinyot_base_rot(o->bo, ZQ_NOTS, choice, k0, k1, rk) != 0) {
        goto done;
    }
    memset(flips, 0, sizeof(flips));
    for (t = 0U; t < ZQ_REPS; t++) {
        for (h = 0U; h < ZQ_DEPTH; h++) {
            size_t k = t * ZQ_DEPTH + h;
            uint8_t lb =
                (uint8_t)((v->lambda[t] >> (ZQ_DEPTH - 1U - h)) & 1U);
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
    for (t = 0U; t < ZQ_REPS; t++) {
        for (h = 0U; h < ZQ_DEPTH; h++) {
            size_t k = t * ZQ_DEPTH + h;
            uint8_t f = off_getbit(pflips, k);
            tpc_gf_t key0 = gf_load(&k0[k]);
            tpc_gf_t key1 = gf_load(&k1[k]);
            tpc_gf_t kdiff = tpc_gf_xor(key0, key1);
            unsigned int b;
            for (b = 0U; b < 2U; b++) {
                uint8_t pad[16];
                size_t i;
                zq_ot_hash(pad, o, me, (uint32_t)k,
                           tpc_gf_xor(key0, tpc_gf_sel(b ^ f, kdiff)));
                for (i = 0U; i < 16U; i++) {
                    msg[k * 32U + b * 16U + i] =
                        (uint8_t)(sums[t][h][b][i] ^ pad[i]);
                }
                off_zeroize(pad, sizeof(pad));
            }
        }
        for (idx = 0U; idx < OFF_LEAVES; idx++) {
            zq_leaf_hash(
                msg + ZQ_NOTS * 32U + (t * OFF_LEAVES + idx) * ZQ_LEAF_COM,
                o, me, (uint32_t)t, (uint32_t)idx,
                zq_leaf_at(v->leaf_p, t, idx));
        }
    }
    if (off_exchange(o, msg, mlen, peer, mlen) != 0) {
        goto done;
    }

    for (t = 0U; t < ZQ_REPS; t++) {
        uint8_t *lv = zq_leaf_at(v->leaf_v, t, 0U);
        size_t path = 0U;
        memset(lv, 0, OFF_LEAVES * 16U);
        for (h = 0U; h < ZQ_DEPTH; h++) {
            size_t k = t * ZQ_DEPTH + h;
            size_t cnt = (size_t)1 << h;
            uint8_t lb =
                (uint8_t)((v->lambda[t] >> (ZQ_DEPTH - 1U - h)) & 1U);
            uint8_t c = (uint8_t)(1U ^ lb);
            uint8_t pad[16];
            uint8_t sib[16];
            size_t sibling;
            size_t i;
            for (idx = cnt; idx-- > 0U;) {
                uint8_t l[16];
                uint8_t r[16];
                if (h > 0U && idx == path) {
                    memset(lv + 16U * (2U * idx), 0, 32U);
                    continue;
                }
                if (h == 0U) {
                    memset(lv, 0, 32U);
                    break;
                }
                zq_ggm_expand(o, lv + 16U * idx, l, r);
                memcpy(lv + 16U * (2U * idx), l, 16U);
                memcpy(lv + 16U * (2U * idx + 1U), r, 16U);
            }
            zq_ot_hash(pad, o, pe, (uint32_t)k, gf_load(&rk[k]));
            for (i = 0U; i < 16U; i++) {
                sib[i] = (uint8_t)(peer[k * 32U + c * 16U + i] ^ pad[i]);
            }
            off_zeroize(pad, sizeof(pad));
            sibling = 2U * path + c;
            for (idx = c; idx < 2U * cnt; idx += 2U) {
                if (idx != sibling) {
                    for (i = 0U; i < 16U; i++) {
                        sib[i] ^= lv[16U * idx + i];
                    }
                }
            }
            memcpy(lv + 16U * sibling, sib, 16U);
            path = 2U * path + lb;
        }
        for (idx = 0U; idx < OFF_LEAVES; idx++) {
            uint8_t hc[ZQ_LEAF_COM];
            if (idx == v->lambda[t]) {
                continue;
            }
            zq_leaf_hash(hc, o, pe, (uint32_t)t, (uint32_t)idx,
                         lv + 16U * idx);
            if (memcmp(hc,
                       peer + ZQ_NOTS * 32U +
                           (t * OFF_LEAVES + idx) * ZQ_LEAF_COM,
                       ZQ_LEAF_COM) != 0) {
                goto done;
            }
        }
        memset(lv + 16U * v->lambda[t], 0, 16U);
    }
    rc = 0;
done:
    off_zeroize(choice, sizeof(choice));
    off_zeroize(k0, sizeof(k0));
    off_zeroize(k1, sizeof(k1));
    off_zeroize(rk, sizeof(rk));
    if (sums != NULL) {
        off_zeroize(sums, ZQ_REPS * sizeof(*sums));
        free(sums);
    }
    free(msg);
    free(peer);
    if (rc != 0) {
        zq_vole_release(v);
    }
    return rc;
}

static void zq_leaf_seed(uint8_t out[32], const uint8_t pid[32],
                         const uint8_t leaf[16], uint8_t prover,
                         uint8_t rep, uint64_t ctr)
{
    uint8_t in[1 + 32 + 1 + 16 + 1 + 1 + 8];
    unsigned int i;
    in[0] = OFF_TAG_VOLE_PRG;
    memcpy(in + 1, pid, 32U);
    in[33] = OFF_SUB_LEAF_EXPAND_Q;
    memcpy(in + 34, leaf, 16U);
    in[50] = prover;
    in[51] = rep;
    for (i = 0U; i < 8U; i++) {
        in[52 + i] = (uint8_t)((ctr >> (8U * i)) & 0xFFU);
    }
    tpc_shake256(out, 32U, in, sizeof(in));
}

static void zq_zk_chal(uint8_t out[16], const uint8_t pid[32],
                       const uint8_t seed[32])
{
    uint8_t cin[1 + 32 + 32 + 4];
    cin[0] = OFF_TAG_ZK_CHAL;
    memcpy(cin + 1, pid, 32U);
    memcpy(cin + 33, seed, 32U);
    cin[65] = 1U;
    cin[66] = 0U;
    cin[67] = 0U;
    cin[68] = 0x80U;
    tpc_shake256(out, 16U, cin, sizeof(cin));
}

/*
 * Expand one repetition of Z_q sVOLE:
 *   acc[j]  = sum_{e != skip} G_e[j] mod q
 *   eacc[j] = sum_{e != skip} e * G_e[j] mod q
 */
static void zq_expand_rep(const tpc_off_t *o, const uint8_t *leaves,
                          uint8_t prover, uint32_t t, uint64_t ctr,
                          size_t m, unsigned int skip, uint64_t *acc,
                          uint64_t *eacc, uint32_t *g)
{
    unsigned int e;
    size_t j;
    memset(acc, 0, m * sizeof(uint64_t));
    memset(eacc, 0, m * sizeof(uint64_t));
    for (e = 0U; e < OFF_LEAVES; e++) {
        uint8_t seed[32];
        if (e == skip) {
            continue;
        }
        zq_leaf_seed(seed, o->pid, leaves + 16U * e, prover, (uint8_t)t,
                     ctr);
        tpc_prg_expand_mod_q(g, m, seed);
        for (j = 0U; j < m; j++) {
            uint64_t val = (uint64_t)g[j];
            acc[j] += val;
            eacc[j] += (uint64_t)e * val;
        }
    }
    for (j = 0U; j < m; j++) {
        acc[j] %= (uint64_t)TPC_Q_U32;
        eacc[j] %= (uint64_t)TPC_Q_U32;
    }
}

/*
 * Commit to m canonical values x in [0, q).
 * Outputs: mac[rep][m] (own prover MACs), key[rep][m] (keys on peer's).
 * Invariant: key[t][j] = (mac_peer[t][j] + x_peer[j] * lambda[t]) mod q.
 */
static int zq_commit(tpc_off_t *o, zq_vole_t *v, size_t m,
                     const uint32_t *x, uint32_t *mac, uint32_t *key)
{
    size_t plen = (ZQ_REPS * m * Z23_BITS + 7U) / 8U;
    uint64_t *acc = (uint64_t *)malloc(m * sizeof(uint64_t));
    uint64_t *eacc = (uint64_t *)malloc(m * sizeof(uint64_t));
    uint32_t *g = (uint32_t *)malloc(m * sizeof(uint32_t) + 64U);
    uint32_t *dl = (uint32_t *)malloc(ZQ_REPS * m * sizeof(uint32_t));
    uint8_t *sb = (uint8_t *)malloc(plen + 1U);
    uint8_t *rb = (uint8_t *)malloc(plen + 1U);
    uint64_t ctr = v->ext_ctr++;
    size_t t;
    size_t j;
    int rc = -1;

    if (acc == NULL || eacc == NULL || g == NULL || dl == NULL ||
        sb == NULL || rb == NULL) {
        goto done;
    }
    for (t = 0U; t < ZQ_REPS; t++) {
        zq_expand_rep(o, zq_leaf_at(v->leaf_p, t, 0U), o->id, (uint32_t)t,
                      ctr, m, OFF_LEAVES, acc, eacc, g);
        for (j = 0U; j < m; j++) {
            uint32_t u = (uint32_t)acc[j];
            dl[t * m + j] =
                (uint32_t)tpc_sub_mod((int32_t)x[j], (int32_t)u);
            mac[t * m + j] = (uint32_t)tpc_mod_q(-(int64_t)eacc[j]);
        }
    }
    tpc_pack_bits(sb, dl, ZQ_REPS * m, Z23_BITS);
    if (off_exchange(o, sb, plen, rb, plen) != 0) {
        goto done;
    }
    tpc_unpack_bits(dl, rb, ZQ_REPS * m, Z23_BITS);
    for (t = 0U; t < ZQ_REPS; t++) {
        uint64_t lam = (uint64_t)v->lambda[t];
        zq_expand_rep(o, zq_leaf_at(v->leaf_v, t, 0U),
                      (uint8_t)(1U - o->id), (uint32_t)t, ctr, m,
                      (unsigned int)lam, acc, eacc, g);
        for (j = 0U; j < m; j++) {
            uint64_t d = dl[t * m + j];
            uint64_t s;
            if (d >= TPC_Q_U32) {
                goto done;
            }
            s = (acc[j] + d) % (uint64_t)TPC_Q_U32;
            key[t * m + j] =
                (uint32_t)tpc_mod_q((int64_t)(lam * s) - (int64_t)eacc[j]);
        }
    }
    rc = 0;
done:
    free(acc);
    free(eacc);
    free(g);
    free(dl);
    free(sb);
    free(rb);
    return rc;
}

/* ------------------------------------------- Pi_Dual over Z_q (ZK2) -- */

typedef struct {
    tpc_gf_t t;
    uint8_t v;
} zqcw_t;

typedef struct {
    tpc_off_t *o;
    int prover;
    /* 0: prover corr-only pass; 1: prover tags+horner; 2: verifier */
    int mode;
    size_t next;
    size_t buf_pos;
    const tpc_abits_t *cot;
    uint8_t *corr;
    tpc_gf_t *a0;
    tpc_gf_t *a1;
} zqzk_t;

static zqcw_t zqcw_xor(zqcw_t a, zqcw_t b)
{
    zqcw_t r;
    r.t = tpc_gf_xor(a.t, b.t);
    r.v = (uint8_t)(a.v ^ b.v);
    return r;
}

static zqcw_t zqcw_addc(const zqzk_t *z, zqcw_t a, unsigned int c)
{
    if (z->prover) {
        a.v = (uint8_t)(a.v ^ (c & 1U));
    } else {
        a.t = tpc_gf_xor(a.t, tpc_gf_sel(c, z->o->delta));
    }
    return a;
}

static zqcw_t zqcw_const(const zqzk_t *z, unsigned int c)
{
    zqcw_t r;
    r.v = 0U;
    r.t.lo = r.t.hi = 0U;
    return zqcw_addc(z, r, c);
}

static zqcw_t zqzk_and(zqzk_t *z, zqcw_t x, zqcw_t y)
{
    size_t k = z->next++;
    zqcw_t r;
    if (z->mode == 0) {
        uint8_t v = (uint8_t)(x.v & y.v);
        uint8_t rb = z->cot->bit[k];
        z->corr[k >> 3] =
            (uint8_t)(z->corr[k >> 3] | (uint8_t)((v ^ rb) << (k & 7U)));
        r.v = v;
        r.t.lo = r.t.hi = 0U;
    } else if (z->mode == 1) {
        size_t o = z->buf_pos++;
        uint8_t v = (uint8_t)(x.v & y.v);
        tpc_gf_t mr = gf_load(&z->cot->mac[k]);
        z->a0[o] = tpc_f128_mul(x.t, y.t);
        z->a1[o] = tpc_gf_xor(
            tpc_gf_xor(tpc_gf_sel(x.v, y.t), tpc_gf_sel(y.v, x.t)), mr);
        r.v = v;
        r.t = mr;
    } else {
        size_t o = z->buf_pos++;
        uint8_t d = off_getbit(z->corr, k);
        tpc_gf_t kz = tpc_gf_xor(gf_load(&z->cot->key[k]),
                                 tpc_gf_sel(d, z->o->delta));
        z->a0[o] = tpc_f128_mul_add(x.t, y.t, kz, z->o->delta);
        r.v = 0U;
        r.t = kz;
    }
    return r;
}

/* Exact range flag [x >= q] on 23 committed bits (22 ANDs). */
static zqcw_t zqzk_flag23(zqzk_t *z, const zqcw_t *x)
{
    zqcw_t hi = x[13];
    zqcw_t lo_inv = zqcw_addc(z, x[0], 1U);
    unsigned int b;
    for (b = 14U; b < Z23_BITS; b++) {
        hi = zqzk_and(z, hi, x[b]);
    }
    for (b = 1U; b < 13U; b++) {
        lo_inv = zqzk_and(z, lo_inv, zqcw_addc(z, x[b], 1U));
    }
    return zqzk_and(z, hi, zqcw_addc(z, lo_inv, 1U));
}

/*
 * Exact 23-bit modular subtraction acc = SUBQ(acc, x) (45 ANDs):
 *   d = acc - x mod 2^23, bo = [acc < x] (23 ANDs)
 *   out = d + bo * q mod 2^23, q = 0x7FE001 (22 ANDs).
 */
static void zqzk_subq23(zqzk_t *z, zqcw_t *acc, const zqcw_t *x)
{
    zqcw_t d[Z23_BITS];
    zqcw_t bo;
    zqcw_t c;
    unsigned int b;

    /* 23-bit subtraction with borrow out. */
    d[0] = zqcw_xor(acc[0], x[0]);
    bo = zqzk_and(z, zqcw_addc(z, acc[0], 1U), x[0]);
    for (b = 1U; b < Z23_BITS; b++) {
        zqcw_t nb;
        d[b] = zqcw_xor(zqcw_xor(acc[b], x[b]), bo);
        nb = zqcw_xor(bo,
                      zqzk_and(z, zqcw_addc(z, zqcw_xor(acc[b], bo), 1U),
                               zqcw_xor(x[b], bo)));
        bo = nb;
    }

    /* Add bo * q mod 2^23 (q has bits 0 and 13..22 set). */
    acc[0] = zqcw_xor(d[0], bo);
    c = zqzk_and(z, d[0], bo);
    for (b = 1U; b < 13U; b++) {
        acc[b] = zqcw_xor(d[b], c);
        c = zqzk_and(z, d[b], c);
    }
    for (b = 13U; b + 1U < Z23_BITS; b++) {
        zqcw_t nc;
        acc[b] = zqcw_xor(zqcw_xor(d[b], bo), c);
        nc = zqcw_xor(c, zqzk_and(z, zqcw_xor(d[b], c), zqcw_xor(bo, c)));
        c = nc;
    }
    acc[Z23_BITS - 1U] = zqcw_xor(zqcw_xor(d[Z23_BITS - 1U], bo), c);
}

static void zq_load_val(const tpc_off_t *o, int prover,
                        const tpc_abits_t *bits, size_t j, uint32_t value,
                        zqcw_t *out)
{
    unsigned int b;
    for (b = 0U; b < Z23_BITS; b++) {
        size_t w = j * Z23_BITS + b;
        if (prover) {
            out[b].v = (uint8_t)((value >> b) & 1U);
            out[b].t = gf_load(&bits->mac[w]);
        } else {
            out[b].v = 0U;
            out[b].t = tpc_gf_xor(gf_load(&bits->key[w]),
                                  tpc_gf_sel(bits->bit[w], o->delta));
        }
    }
}

static int zq_in_subset(const uint8_t *sub, size_t m, size_t k, size_t j)
{
    size_t bb = (m + 7U) / 8U;
    return (sub[k * bb + (j >> 3)] >> (j & 7U)) & 1U;
}

static void zq_check_layout(const uint8_t *sub, size_t m,
                            size_t gate_base[ZQ_LINK_CHECKS],
                            size_t *total_out, size_t *max_out)
{
    size_t k;
    size_t j;
    size_t acc = 0U;
    size_t mx = 1U;
    for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
        size_t c = 0U;
        size_t gl;
        for (j = 0U; j < m; j++) {
            c += (size_t)zq_in_subset(sub, m, k, j);
        }
        gl = 22U + c * 45U;
        gate_base[k] = acc;
        acc += gl;
        if (gl > mx) {
            mx = gl;
        }
    }
    *total_out = acc;
    *max_out = mx;
}

static void zq_zk_eval_check(zqzk_t *z, size_t k, size_t m,
                             const uint8_t *sub, const tpc_abits_t *xb,
                             const uint32_t *xv, const tpc_abits_t *rb,
                             const uint32_t *rv, uint32_t Xk,
                             tpc_gf_t *zero_k)
{
    zqcw_t acc[Z23_BITS];
    zqcw_t xin[Z23_BITS];
    zqcw_t rho[Z23_BITS];
    zqcw_t flg;
    size_t j;
    unsigned int b;

    zq_load_val(z->o, z->prover, rb, k, rv != NULL ? rv[k] : 0U, rho);
    flg = zqzk_flag23(z, rho);
    if (zero_k != NULL) {
        zero_k[0] = flg.t;
    }
    for (b = 0U; b < Z23_BITS; b++) {
        acc[b] = zqcw_const(z, (Xk >> b) & 1U);
    }
    for (j = 0U; j < m; j++) {
        if (zq_in_subset(sub, m, k, j)) {
            zq_load_val(z->o, z->prover, xb, j, xv != NULL ? xv[j] : 0U,
                        xin);
            zqzk_subq23(z, acc, xin);
        }
    }
    if (zero_k != NULL) {
        for (b = 0U; b < Z23_BITS; b++) {
            zero_k[1U + b] = zqcw_xor(acc[b], rho[b]).t;
        }
    }
}

static tpc_gf_t zq_horner(const tpc_gf_t *v, size_t cnt, tpc_gf_t r)
{
    return tpc_f128_horner(v, cnt, r);
}

static void zq_zero_hash(uint8_t out[32], const tpc_off_t *o,
                         const uint8_t ctx[OFF_CTX_LEN], uint8_t prover,
                         const tpc_gf_t *t, size_t cnt)
{
    tpc_shake256_t st;
    uint8_t hdr[1 + 32 + OFF_CTX_LEN + 1];
    uint8_t buf[16];
    size_t k;
    hdr[0] = OFF_TAG_ZK;
    memcpy(hdr + 1, o->pid, 32U);
    memcpy(hdr + 33, ctx, OFF_CTX_LEN);
    hdr[33 + OFF_CTX_LEN] = prover;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, hdr, sizeof(hdr));
    for (k = 0U; k < cnt; k++) {
        tpc_block128_store_le(buf,
                              tpc_block128_from_u64(t[k].lo, t[k].hi));
        tpc_shake256_absorb(&st, buf, 16U);
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, 32U);
    tpc_shake256_release(&st);
}

static int zq_link(tpc_off_t *o, zq_vole_t *v, size_t m, const uint32_t *x,
                   const uint32_t *mac, const uint32_t *key,
                   const tpc_abits_t bits[2])
{
    const unsigned int me = o->id;
    const unsigned int pe = 1U - o->id;
    const size_t bb = (m + 7U) / 8U;
    const size_t nzero = ZQ_LINK_CHECKS * (1U + Z23_BITS);
    uint32_t rho[ZQ_LINK_CHECKS];
    uint8_t rbits[ZQ_LINK_CHECKS * Z23_BITS];
    tpc_abits_t rw[2];
    uint32_t *rmac = NULL;
    uint32_t *rkey = NULL;
    uint8_t *sub[2] = {NULL, NULL};
    uint32_t Xme[ZQ_LINK_CHECKS];
    uint32_t Xpe[ZQ_LINK_CHECKS];
    uint32_t *nbuf = NULL;
    uint8_t ctx[OFF_CTX_LEN];
    uint8_t seed[32];
    uint8_t lab[9];
    size_t xlen = (ZQ_LINK_CHECKS * Z23_BITS + 7U) / 8U;
    uint8_t sb[ZQ_LINK_CHECKS * 3U + 32U];
    uint8_t rb[ZQ_LINK_CHECKS * 3U + 32U];
    size_t nand[2];
    size_t nmax;
    tpc_abits_t cot;
    zqzk_t zp;
    zqzk_t zv;
    tpc_gf_t *zero_p = NULL;
    tpc_gf_t *zero_v = NULL;
    uint8_t *pcorr = NULL;
    size_t clen;
    size_t abuf_bytes = 0U;
    size_t k;
    size_t j;
    size_t t;
    unsigned int b;
    int rc = -1;

    memset(rw, 0, sizeof(rw));
    memset(&cot, 0, sizeof(cot));
    memset(&zp, 0, sizeof(zp));
    memset(&zv, 0, sizeof(zv));
    off_ctx(o, ctx, OFF_CTX_LINK_Q, 1U, 0U);

    /* 1. Uniform Z_q masks rho_k: bits as inputs, values as commitments.
     */
    rmac = (uint32_t *)malloc(ZQ_REPS * ZQ_LINK_CHECKS * sizeof(uint32_t));
    rkey = (uint32_t *)malloc(ZQ_REPS * ZQ_LINK_CHECKS * sizeof(uint32_t));
    if (rmac == NULL || rkey == NULL) {
        goto done;
    }
    for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
        rho[k] = (uint32_t)tpc_prg_mod_q(&o->prg);
        for (b = 0U; b < Z23_BITS; b++) {
            rbits[k * Z23_BITS + b] = (uint8_t)((rho[k] >> b) & 1U);
        }
    }
    if (tpc_off_input(o, ZQ_LINK_CHECKS * Z23_BITS, rbits, rw) != 0 ||
        zq_commit(o, v, ZQ_LINK_CHECKS, rho, rmac, rkey) != 0) {
        goto done;
    }

    /* 2. Subsets from a public coin drawn after all commitments. */
    if (off_coin(o, seed) != 0) {
        goto done;
    }
    for (b = 0U; b < 2U; b++) {
        sub[b] = (uint8_t *)malloc(ZQ_LINK_CHECKS * bb);
        if (sub[b] == NULL) {
            goto done;
        }
        off_label(lab, OFF_CTX_LINK_Q, 1U, b);
        off_exp(seed, lab, sizeof(lab), sub[b], ZQ_LINK_CHECKS * bb);
        if (m % 8U != 0U) {
            for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
                sub[b][k * bb + bb - 1U] &=
                    (uint8_t)((1U << (m % 8U)) - 1U);
            }
        }
    }

    /* 3. Open masked subset sums X_k = sum_{j in S_k} x_j + rho_k mod q.
     */
    nbuf = (uint32_t *)malloc(ZQ_REPS * ZQ_LINK_CHECKS * sizeof(uint32_t));
    if (nbuf == NULL) {
        goto done;
    }
    for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
        uint64_t s = rho[k];
        for (j = 0U; j < m; j++) {
            if (zq_in_subset(sub[me], m, k, j)) {
                s += x[j];
            }
        }
        Xme[k] = (uint32_t)(s % (uint64_t)TPC_Q_U32);
        for (t = 0U; t < ZQ_REPS; t++) {
            uint64_t ms = rmac[t * ZQ_LINK_CHECKS + k];
            for (j = 0U; j < m; j++) {
                if (zq_in_subset(sub[me], m, k, j)) {
                    ms += mac[t * m + j];
                }
            }
            nbuf[t * ZQ_LINK_CHECKS + k] =
                (uint32_t)(ms % (uint64_t)TPC_Q_U32);
        }
    }
    tpc_pack_bits(sb, Xme, ZQ_LINK_CHECKS, Z23_BITS);
    oracle_mac_zq(sb + xlen, ctx, OFF_CTX_LEN, (uint8_t)me, nbuf,
                  ZQ_REPS * ZQ_LINK_CHECKS);
    if (off_exchange(o, sb, xlen + 32U, rb, xlen + 32U) != 0) {
        goto done;
    }
    {
        uint8_t hv[32];
        tpc_unpack_bits(Xpe, rb, ZQ_LINK_CHECKS, Z23_BITS);
        for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
            if (Xpe[k] >= TPC_Q_U32) {
                goto done;
            }
        }
        for (t = 0U; t < ZQ_REPS; t++) {
            uint64_t lam = (uint64_t)v->lambda[t];
            for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
                uint64_t ks = rkey[t * ZQ_LINK_CHECKS + k];
                for (j = 0U; j < m; j++) {
                    if (zq_in_subset(sub[pe], m, k, j)) {
                        ks += key[t * m + j];
                    }
                }
                ks %= (uint64_t)TPC_Q_U32;
                nbuf[t * ZQ_LINK_CHECKS + k] = (uint32_t)tpc_mod_q(
                    (int64_t)ks - (int64_t)(lam * (uint64_t)Xpe[k]));
            }
        }
        oracle_mac_zq(hv, ctx, OFF_CTX_LEN, (uint8_t)pe, nbuf,
                      ZQ_REPS * ZQ_LINK_CHECKS);
        if (memcmp(hv, rb + xlen, 32U) != 0) {
            goto done;
        }
    }

    /* 4. QuickSilver zero-knowledge proofs over Z_q (streamed per check).
     */
    {
        size_t gate_base[2][ZQ_LINK_CHECKS];
        size_t max_g[2];
        size_t max_buf;
        zq_check_layout(sub[0], m, gate_base[0], &nand[0], &max_g[0]);
        zq_check_layout(sub[1], m, gate_base[1], &nand[1], &max_g[1]);
        nmax = nand[0] > nand[1] ? nand[0] : nand[1];
        max_buf = max_g[0] > max_g[1] ? max_g[0] : max_g[1];
        abuf_bytes = max_buf * sizeof(tpc_gf_t);
        if (tpc_tinyot_abits(o->bo, nmax + 128U, &cot) != 0) {
            goto done;
        }
        clen = (nmax + 7U) / 8U;
        zp.o = zv.o = o;
        zp.prover = 1;
        zv.prover = 0;
        zp.cot = zv.cot = &cot;
        zp.corr = (uint8_t *)calloc(clen + 1U, 1U);
        zv.corr = pcorr = (uint8_t *)calloc(clen + 1U, 1U);
        zp.a0 = (tpc_gf_t *)malloc(abuf_bytes);
        zp.a1 = (tpc_gf_t *)malloc(abuf_bytes);
        zv.a0 = zp.a0;
        zero_p = (tpc_gf_t *)malloc(nzero * sizeof(tpc_gf_t));
        zero_v = (tpc_gf_t *)malloc(nzero * sizeof(tpc_gf_t));
        if (zp.corr == NULL || zv.corr == NULL || zp.a0 == NULL ||
            zp.a1 == NULL || zero_p == NULL || zero_v == NULL) {
            goto done;
        }
        /* Prover pass 1: compute packed AND corrections only. */
        zp.mode = 0;
        zp.next = 0U;
        for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
            zq_zk_eval_check(&zp, k, m, sub[me], &bits[me], x, &rw[me],
                             rho, Xme[k], NULL);
        }
        if (off_exchange(o, zp.corr, clen, pcorr, clen) != 0) {
            goto done;
        }
        {
            uint8_t zs[32];
            uint8_t msg[64 + 32];
            uint8_t pmsg[64 + 32];
            tpc_gf_t r;
            tpc_gf_t ms;
            tpc_gf_t as;
            tpc_gf_t ks;
            tpc_gf_t u_sum;
            tpc_gf_t v_sum;
            tpc_gf_t w_sum;
            tpc_gf_t U;
            tpc_gf_t V;
            tpc_gf_t W;
            tpc_gf_t chk;
            if (off_coin(o, zs) != 0) {
                goto done;
            }
            {
                uint8_t rr[16];
                zq_zk_chal(rr, o->pid, zs);
                r = load_gf(rr);
            }
            ms.lo = ms.hi = as.lo = as.hi = ks.lo = ks.hi = 0U;
            for (k = 0U; k < 128U; k++) {
                tpc_gf_t xk;
                xk.lo = (k < 64U) ? (1ULL << k) : 0U;
                xk.hi = (k < 64U) ? 0U : (1ULL << (k - 64U));
                ms = tpc_gf_xor(
                    ms, tpc_f128_mul(gf_load(&cot.mac[nmax + k]), xk));
                as = tpc_gf_xor(as, tpc_gf_sel(cot.bit[nmax + k], xk));
                ks = tpc_gf_xor(
                    ks, tpc_f128_mul(gf_load(&cot.key[nmax + k]), xk));
            }
            /* Prover pass 2: evaluate and fold Horner one check at a time.
             */
            zp.mode = 1;
            zp.next = 0U;
            u_sum.lo = u_sum.hi = v_sum.lo = v_sum.hi = 0U;
            for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
                tpc_gf_t sc;
                zp.buf_pos = 0U;
                zq_zk_eval_check(&zp, k, m, sub[me], &bits[me], x, &rw[me],
                                 rho, Xme[k],
                                 zero_p + k * (1U + Z23_BITS));
                sc = tpc_f128_pow(r, gate_base[me][k]);
                u_sum = tpc_gf_xor(
                    u_sum,
                    tpc_f128_mul(zq_horner(zp.a0, zp.buf_pos, r), sc));
                v_sum = tpc_gf_xor(
                    v_sum,
                    tpc_f128_mul(zq_horner(zp.a1, zp.buf_pos, r), sc));
            }
            U = tpc_gf_xor(u_sum, ms);
            V = tpc_gf_xor(v_sum, as);
            store_gf(msg, U);
            store_gf(msg + 16, V);
            zq_zero_hash(msg + 32, o, ctx, (uint8_t)me, zero_p, nzero);
            memset(msg + 64, 0, 32U);
            if (off_exchange(o, msg, 64U, pmsg, 64U) != 0) {
                goto done;
            }
            /* Verifier pass: evaluate and fold Horner one check at a time.
             */
            zv.mode = 2;
            zv.next = 0U;
            w_sum.lo = w_sum.hi = 0U;
            for (k = 0U; k < ZQ_LINK_CHECKS; k++) {
                tpc_gf_t sc;
                zv.buf_pos = 0U;
                zq_zk_eval_check(&zv, k, m, sub[pe], &bits[pe], NULL,
                                 &rw[pe], NULL, Xpe[k],
                                 zero_v + k * (1U + Z23_BITS));
                sc = tpc_f128_pow(r, gate_base[pe][k]);
                w_sum = tpc_gf_xor(
                    w_sum,
                    tpc_f128_mul(zq_horner(zv.a0, zv.buf_pos, r), sc));
            }
            W = tpc_gf_xor(w_sum, ks);
            chk = tpc_gf_xor(load_gf(pmsg),
                             tpc_f128_mul(load_gf(pmsg + 16), o->delta));
            zq_zero_hash(msg + 64, o, ctx, (uint8_t)pe, zero_v, nzero);
            if (W.lo != chk.lo || W.hi != chk.hi ||
                memcmp(msg + 64, pmsg + 32, 32U) != 0) {
                goto done;
            }
        }
    }
    rc = 0;
done:
    tpc_abits_release(&rw[0]);
    tpc_abits_release(&rw[1]);
    tpc_abits_release(&cot);
    free(rmac);
    free(rkey);
    free(sub[0]);
    free(sub[1]);
    free(nbuf);
    free(zp.corr);
    free(pcorr);
    off_zeroize(zp.a0, abuf_bytes);
    off_zeroize(zp.a1, abuf_bytes);
    free(zp.a0);
    free(zp.a1);
    free(zero_p);
    free(zero_v);
    off_trim_heap();
    return rc;
}

/* ----------------------------------------------------- public entry -- */

int tpc_off_keygen(tpc_off_t *o, tpc_party_t *P)
{
    const tpc_params_t *p;
    const char *sub;
    size_t lN;
    size_t kN;
    size_t G;
    unsigned int n;
    uint16_t nmask;
    tpc_gmw_circuit_t kg_circ;
    tpc_gmw_t gmw;
    uint8_t rho[32];
    uint32_t *sq = NULL;
    uint16_t *sn = NULL;
    tpc_abits_t w_q[2];
    tpc_abits_t w_n[2];
    zq_vole_t zv;
    uint32_t *qmac = NULL;
    uint32_t *qkey = NULL;
    uint32_t *tmac = NULL;
    uint32_t *tkey = NULL;
    int32_t t_me[TPC_MAX_K * TPC_N];
    uint32_t t_pe[TPC_MAX_K * TPC_N];
    uint32_t t1_u32[TPC_MAX_K * TPC_N];
    uint8_t *t_sb = NULL;
    uint8_t *t_rb = NULL;
    size_t kept = 0U;
    size_t i;
    size_t t;
    unsigned int bb;
    int rc = -1;

    memset(&kg_circ, 0, sizeof(kg_circ));
    memset(w_q, 0, sizeof(w_q));
    memset(w_n, 0, sizeof(w_n));
    memset(&zv, 0, sizeof(zv));
    if (o == NULL || P == NULL || o->dead || P->dead || P->has_key ||
        P->p != o->p || P->id != o->id) {
        return -1;
    }
    p = o->p;
    lN = p->l * TPC_N;
    kN = p->k * TPC_N;
    G = p->gates;
    n = p->n;
    nmask = (uint16_t)((1U << n) - 1U);
    sub = kg_level_subdir(p->level);
    if (sub == NULL) {
        goto done;
    }

    if (off_load_circuit_file(o, sub, "c_kg_keygen", &kg_circ) != 0) {
        goto done;
    }
    if (kg_circ.num_in_ports != 3U || kg_circ.num_out_ports != 4U ||
        kg_circ.in_ports[1].width != Z23_BITS ||
        kg_circ.in_ports[1].role != (int)TPC_GMW_IN_P1 ||
        kg_circ.in_ports[2].width != n ||
        kg_circ.in_ports[2].role != (int)TPC_GMW_IN_P1 ||
        kg_circ.out_ports[0].width != 1U ||
        kg_circ.out_ports[0].role != (int)TPC_GMW_OUT_BOTH ||
        kg_circ.out_ports[1].width != 1U ||
        kg_circ.out_ports[1].role != (int)TPC_GMW_OUT_BOTH ||
        kg_circ.out_ports[2].width != Z23_BITS ||
        kg_circ.out_ports[2].role != (int)TPC_GMW_OUT_P0 ||
        kg_circ.out_ports[3].width != n ||
        kg_circ.out_ports[3].role != (int)TPC_GMW_OUT_P0) {
        goto done;
    }
    if (tpc_gmw_init(&gmw, (int)o->id, o->net, o->bo, o->sec) != 0) {
        goto done;
    }

    off_meter_begin(o, TPC_OFF_KEY);

    /* 1. rho := Coin(kg) with no oracle expansion; A = ExpandA(rho). */
    if (off_coin(o, rho) != 0) {
        goto done;
    }
    tpc_fips_expand_a(P->a_ntt, rho, p);

    /* 2. Batched rejection sampling through C_kg until G valid coeffs. */
    sq = (uint32_t *)malloc(G * sizeof(uint32_t));
    sn = (uint16_t *)malloc(G * sizeof(uint16_t));
    if (sq == NULL || sn == NULL ||
        tpc_abits_alloc(&w_q[0], G * Z23_BITS) != 0 ||
        tpc_abits_alloc(&w_q[1], G * Z23_BITS) != 0 ||
        tpc_abits_alloc(&w_n[0], G * n) != 0 ||
        tpc_abits_alloc(&w_n[1], G * n) != 0) {
        goto done;
    }

    while (kept < G) {
        size_t rem = G - kept;
        size_t M = (p->eta == 2) ? (rem * 17U / 10U + 128U)
                                 : (rem * 19U / 10U + 128U);
        size_t need_tr = M * (size_t)kg_circ.num_and;
        uint32_t *rq = NULL;
        uint16_t *rn = NULL;
        uint8_t *in_priv = NULL;
        uint8_t *out_both = NULL;
        uint8_t *out_priv = NULL;
        tpc_abits_t in_p1;
        tpc_abits_t out_p0;
        tpc_gmw_job_t job;
        tpc_gmw_material_t mat;
        int batch_rc = -1;

        memset(&in_p1, 0, sizeof(in_p1));
        memset(&out_p0, 0, sizeof(out_p0));
        if (off_pool_ensure(o, need_tr) != 0) {
            goto done;
        }
        out_both = (uint8_t *)malloc(M * 2U);
        if (out_both == NULL) {
            goto done;
        }
        if (o->id == 0U) {
            out_priv = (uint8_t *)malloc(M * (Z23_BITS + n));
            if (out_priv == NULL) {
                free(out_both);
                goto done;
            }
        } else {
            rq = (uint32_t *)malloc(M * sizeof(uint32_t));
            rn = (uint16_t *)malloc(M * sizeof(uint16_t));
            in_priv = (uint8_t *)malloc(M * (Z23_BITS + n));
            if (rq == NULL || rn == NULL || in_priv == NULL) {
                free(rq);
                free(rn);
                free(in_priv);
                free(out_both);
                goto done;
            }
            for (i = 0U; i < M; i++) {
                rq[i] = (uint32_t)tpc_prg_mod_q(&o->prg);
                rn[i] = (uint16_t)(tpc_prg_u32(&o->prg) & nmask);
                write_bits_le(in_priv + i * (Z23_BITS + n), rq[i],
                              Z23_BITS);
                write_bits_le(in_priv + i * (Z23_BITS + n) + Z23_BITS,
                              rn[i], n);
            }
        }

        memset(&job, 0, sizeof(job));
        job.circuit = &kg_circ;
        job.n_inst = M;
        job.in_priv = in_priv;
        job.out_both = out_both;
        job.out_priv = out_priv;
        job.out_in_p1 = &in_p1;
        job.out_p0_wires = &out_p0;

        memset(&mat, 0, sizeof(mat));
        mat.triples = &o->pool;
        mat.triple_pos = o->pool_pos;

        if (tpc_gmw_eval(&gmw, &job, &mat) == 0) {
            uint8_t bad_flag = 0U;
            o->pool_pos = mat.triple_pos;
            off_pool_discard_consumed(o);
            for (i = 0U; i < M; i++) {
                bad_flag = (uint8_t)(bad_flag | out_both[2U * i + 1U]);
            }
            if (bad_flag == 0U) {
                for (i = 0U; i < M && kept < G; i++) {
                    if (out_both[2U * i] == 0U) {
                        continue;
                    }
                    if (o->id == 0U) {
                        const uint8_t *op = out_priv + i * (Z23_BITS + n);
                        sq[kept] = read_bits_le(op, Z23_BITS);
                        sn[kept] =
                            (uint16_t)read_bits_le(op + Z23_BITS, n);
                    } else {
                        sq[kept] = rq[i];
                        sn[kept] = rn[i];
                    }
                    for (bb = 0U; bb < Z23_BITS; bb++) {
                        copy_abit(&w_q[0], kept * Z23_BITS + bb, &out_p0,
                                  i * (Z23_BITS + n) + bb);
                        copy_abit(&w_q[1], kept * Z23_BITS + bb, &in_p1,
                                  i * (Z23_BITS + n) + bb);
                    }
                    for (bb = 0U; bb < n; bb++) {
                        copy_abit(&w_n[0], kept * n + bb, &out_p0,
                                  i * (Z23_BITS + n) + Z23_BITS + bb);
                        copy_abit(&w_n[1], kept * n + bb, &in_p1,
                                  i * (Z23_BITS + n) + Z23_BITS + bb);
                    }
                    kept++;
                }
                batch_rc = 0;
            }
        }
        tpc_abits_release(&in_p1);
        tpc_abits_release(&out_p0);
        if (rq != NULL) {
            memset(rq, 0, M * sizeof(uint32_t));
            free(rq);
        }
        if (rn != NULL) {
            memset(rn, 0, M * sizeof(uint16_t));
            free(rn);
        }
        if (in_priv != NULL) {
            memset(in_priv, 0, M * (Z23_BITS + n));
            free(in_priv);
        }
        if (out_priv != NULL) {
            memset(out_priv, 0, M * (Z23_BITS + n));
            free(out_priv);
        }
        free(out_both);
        if (batch_rc != 0) {
            goto done;
        }
    }

    /* 3. Commit [s^i] mod 2^n and [s^i]_q mod q. */
    if (off_gr_commit(o, G, sn, P->sn_mac, P->sn_key) != 0) {
        goto done;
    }
    if (zq_vole_init(o, &zv) != 0) {
        goto done;
    }
    qmac = (uint32_t *)malloc(ZQ_REPS * G * sizeof(uint32_t));
    qkey = (uint32_t *)malloc(ZQ_REPS * G * sizeof(uint32_t));
    if (qmac == NULL || qkey == NULL ||
        zq_commit(o, &zv, G, sq, qmac, qkey) != 0) {
        goto done;
    }

    /* 4. Consistency proofs over Z_{2^n} and Z_q against C_kg wires. */
    off_meter_end(o);
    if (off_link(o, G, sn, P->sn_mac, P->sn_key, w_n) != 0) {
        goto done;
    }
    off_meter_begin(o, TPC_OFF_KEY);
    if (zq_link(o, &zv, G, sq, qmac, qkey, w_q) != 0) {
        goto done;
    }

    /* 5. Bound opening of t^i = A s1^i + s2^i mod q from [s^i]_q. */
    {
        uint8_t ctx[OFF_CTX_LEN];
        uint8_t hv[32];
        size_t tlen = (kN * Z23_BITS + 7U) / 8U;
        int32_t s_i32[(TPC_MAX_L + TPC_MAX_K) * TPC_N];
        uint32_t t_me_u32[TPC_MAX_K * TPC_N];

        tmac = (uint32_t *)malloc(ZQ_REPS * kN * sizeof(uint32_t));
        tkey = (uint32_t *)malloc(ZQ_REPS * kN * sizeof(uint32_t));
        t_sb = (uint8_t *)malloc(tlen + 32U);
        t_rb = (uint8_t *)malloc(tlen + 32U);
        if (tmac == NULL || tkey == NULL || t_sb == NULL || t_rb == NULL) {
            goto done;
        }
        for (i = 0U; i < G; i++) {
            s_i32[i] = (int32_t)sq[i];
        }
        tpc_fips_matvec(t_me, P->a_ntt, s_i32, p);
        for (i = 0U; i < kN; i++) {
            t_me[i] = tpc_add_mod(t_me[i], s_i32[lN + i]);
            t_me_u32[i] = (uint32_t)t_me[i];
        }

        /* Linear combination of MACs and keys: A * v1 + v2 mod q. */
        for (t = 0U; t < ZQ_REPS; t++) {
            int32_t tmp_out[TPC_MAX_K * TPC_N];
            for (i = 0U; i < G; i++) {
                s_i32[i] = (int32_t)qmac[t * G + i];
            }
            tpc_fips_matvec(tmp_out, P->a_ntt, s_i32, p);
            for (i = 0U; i < kN; i++) {
                tmac[t * kN + i] =
                    (uint32_t)tpc_add_mod(tmp_out[i], s_i32[lN + i]);
            }
            for (i = 0U; i < G; i++) {
                s_i32[i] = (int32_t)qkey[t * G + i];
            }
            tpc_fips_matvec(tmp_out, P->a_ntt, s_i32, p);
            for (i = 0U; i < kN; i++) {
                tkey[t * kN + i] =
                    (uint32_t)tpc_add_mod(tmp_out[i], s_i32[lN + i]);
            }
        }
        memset(s_i32, 0, sizeof(s_i32));

        off_ctx(o, ctx, OFF_CTX_KEYGEN, 1U, 0U);
        tpc_pack_bits(t_sb, t_me_u32, kN, Z23_BITS);
        oracle_mac_zq(t_sb + tlen, ctx, OFF_CTX_LEN, o->id, tmac,
                      ZQ_REPS * kN);
        if (off_exchange(o, t_sb, tlen + 32U, t_rb, tlen + 32U) != 0) {
            goto done;
        }
        tpc_unpack_bits(t_pe, t_rb, kN, Z23_BITS);
        for (i = 0U; i < kN; i++) {
            if (t_pe[i] >= TPC_Q_U32) {
                goto done;
            }
        }
        for (t = 0U; t < ZQ_REPS; t++) {
            uint64_t lam = (uint64_t)zv.lambda[t];
            for (i = 0U; i < kN; i++) {
                tkey[t * kN + i] = (uint32_t)tpc_mod_q(
                    (int64_t)tkey[t * kN + i] -
                    (int64_t)(lam * (uint64_t)t_pe[i]));
            }
        }
        oracle_mac_zq(hv, ctx, OFF_CTX_LEN, (uint8_t)(1U - o->id), tkey,
                      ZQ_REPS * kN);
        if (memcmp(hv, t_rb + tlen, 32U) != 0) {
            goto done;
        }
    }

    /* 6. Reconstruct t, Power2Round -> (t1, t0), pk and tr. */
    for (i = 0U; i < kN; i++) {
        int32_t r1;
        P->t[i] = tpc_add_mod(t_me[i], (int32_t)t_pe[i]);
        power2round(P->t[i], &r1, &P->t0[i]);
        t1_u32[i] = (uint32_t)r1;
    }
    memcpy(P->pk, rho, 32U);
    tpc_pack_bits(P->pk + 32, t1_u32, kN, 10U);
    tpc_fips_h2(P->tr, TPC_TR_BYTES, P->pk, p->pk_bytes, NULL, 0U);

    for (i = 0U; i < lN; i++) {
        P->s1q[i] = (int32_t)sq[i];
    }
    memcpy(P->sn, sn, G * sizeof(uint16_t));
    if (tpc_off_bind_party(o, P) != 0) {
        goto done;
    }
    P->has_key = 1;
    off_meter_end(o);
    rc = 0;

done:
    if (rc != 0) {
        off_fail(o);
        tpc_party_retire(P);
    }
    tpc_gmw_circuit_free(&kg_circ);
    tpc_abits_release(&w_q[0]);
    tpc_abits_release(&w_q[1]);
    tpc_abits_release(&w_n[0]);
    tpc_abits_release(&w_n[1]);
    zq_vole_release(&zv);
    if (sq != NULL) {
        memset(sq, 0, G * sizeof(uint32_t));
        free(sq);
    }
    if (sn != NULL) {
        memset(sn, 0, G * sizeof(uint16_t));
        free(sn);
    }
    free(qmac);
    free(qkey);
    free(tmac);
    free(tkey);
    free(t_sb);
    free(t_rb);
    off_trim_heap();
    return rc;
}

#ifdef TPC_TESTING
void tpc_test_off_zq_mac(uint8_t out[32], const uint8_t *ctx,
                         size_t ctxlen, uint8_t sender,
                         const uint32_t *elems, size_t nelems)
{
    oracle_mac_zq(out, ctx, ctxlen, sender, elems, nelems);
}

void tpc_test_off_zq_ggm(uint8_t out[32], const uint8_t pid[32],
                         const uint8_t seed[16])
{
    tpc_off_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.pid, pid, 32U);
    zq_ggm_expand(&tmp, seed, out, out + 16);
}

void tpc_test_off_zq_leaf_seed(uint8_t out[32], const uint8_t pid[32],
                               const uint8_t leaf[16], uint8_t prover,
                               uint8_t rep, uint64_t ctr)
{
    zq_leaf_seed(out, pid, leaf, prover, rep, ctr);
}

void tpc_test_off_zq_ot_hash(uint8_t out[16], const uint8_t pid[32],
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
    zq_ot_hash(out, &tmp, sender, k, x);
}

void tpc_test_off_zq_leaf_hash(uint8_t out[32], const uint8_t pid[32],
                               uint8_t prover, uint8_t rep, uint8_t idx,
                               const uint8_t leaf[16])
{
    tpc_off_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.pid, pid, 32U);
    zq_leaf_hash(out, &tmp, prover, (uint32_t)rep, (uint32_t)idx, leaf);
}

void tpc_test_off_zq_zk_hash(uint8_t out[32], const uint8_t pid[32],
                             const uint8_t ctx[41], uint8_t prover,
                             const uint8_t *t_le, size_t cnt)
{
    tpc_off_t tmp;
    tpc_gf_t *tv =
        (tpc_gf_t *)malloc((cnt > 0U ? cnt : 1U) * sizeof(tpc_gf_t));
    size_t i;
    if (tv == NULL) {
        return;
    }
    memset(&tmp, 0, sizeof(tmp));
    memcpy(tmp.pid, pid, 32U);
    for (i = 0U; i < cnt; i++) {
        tv[i] = load_gf(t_le + 16U * i);
    }
    zq_zero_hash(out, &tmp, ctx, prover, tv, cnt);
    free(tv);
}

void tpc_test_off_zq_zk_chal(uint8_t out[16], const uint8_t pid[32],
                             const uint8_t seed[32])
{
    zq_zk_chal(out, pid, seed);
}

int tpc_test_off_zq_vole_roundtrip(tpc_off_t *o, size_t m,
                                   const uint32_t *x, uint32_t *mac,
                                   uint32_t *key,
                                   uint8_t lambda_out[TPC_MAC_REPS],
                                   uint8_t *leaf_p_out,
                                   uint8_t *leaf_v_out)
{
    zq_vole_t zv;
    int rc;
    if (o == NULL ||
        (m > 0U && (x == NULL || mac == NULL || key == NULL))) {
        return -1;
    }
    rc = zq_vole_init(o, &zv);
    if (rc == 0) {
        if (lambda_out != NULL) {
            memcpy(lambda_out, zv.lambda, ZQ_REPS);
        }
        if (leaf_p_out != NULL) {
            memcpy(leaf_p_out, zv.leaf_p, ZQ_REPS * OFF_LEAVES * 16U);
        }
        if (leaf_v_out != NULL) {
            memcpy(leaf_v_out, zv.leaf_v, ZQ_REPS * OFF_LEAVES * 16U);
        }
        if (m > 0U) {
            rc = zq_commit(o, &zv, m, x, mac, key);
        }
    }
    zq_vole_release(&zv);
    return rc;
}
#endif /* TPC_TESTING */
