/*
 * Table-driven oracle and domain-tag layout tests.
 *
 * Covers every domain-tagged SHAKE256 call in the library (TPC_TAG_*,
 * OFF_TAG_*, and the 4-way tree-hash framing bytes 0xF1 / 0xF2). Each
 * table entry records the tag byte, field order and byte widths, and
 * total input length for representative parameters. The test builds the
 * reference input directly from each entry's field descriptors, computes
 * the reference digest (or 4-way tree hash), asserts the serialized length
 * matches the recorded length, and compares the digest byte-for-byte with
 * the library's output.
 *
 * Run with -v to print the complete layout table to stdout.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bshare.h"
#include "oracle.h"
#include "params.h"
#include "prg.h"
#include "testing.h"

#ifdef TPC_HAVE_OFFLINE
#    include "bool/tinyot.h"
#    include "offline/internal.h"
#endif

#define TREE_DOM_LEAF 0xF1U
#define TREE_DOM_ROOT 0xF2U

#define MAX_FIELDS 10U
#define MAX_REF_IN 1024U
#define MAX_REF_OUT 128U

#define CHECK(cond, ...)                           \
    do {                                           \
        if (!(cond)) {                             \
            fprintf(stderr, "FAIL: " __VA_ARGS__); \
            fprintf(stderr, "\n");                 \
            exit(1);                               \
        }                                          \
    } while (0)

/* Representative parameter fixture shared by library calls and reference
 * serialization. */
typedef struct {
    uint8_t pid[32];
    uint8_t id0[6];
    uint8_t id1[6];
    uint8_t nonce0[32];
    uint8_t nonce1[32];
    uint32_t att;
    uint8_t sender;
    uint8_t mu[64];
    uint8_t ctilde44[32];
    uint8_t ctx_r2[73];
    uint8_t ctx_off[41];
    uint8_t krel[32];
    uint8_t seed32[32];
    uint8_t seed16[16];
    uint8_t label9[9];
    uint8_t label12[12];
    uint64_t ctr;
    uint32_t bat;
    uint32_t row;
    uint32_t run;
    uint32_t zq_dom;
    uint32_t ot_k;
    uint8_t rep;
    uint8_t leaf_idx;
    uint8_t share32[32];
    uint8_t xored32[32];
    uint8_t salt16[16];
    uint8_t dig32[32];
    uint8_t blk16[16];
    tpc_block128_t blocks4[4];
    uint8_t blocks4_le[64];
    uint16_t gr_elems4[4 * TPC_GR_DEG];
    uint8_t gr_elems4_le[64];
    uint32_t zq_elems4[4];
    uint8_t zq_elems4_le[16];
    uint8_t f68_vals4[4 * 9];
} fixture_t;

static fixture_t g_fix;

static void put_le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)(v & 0xFFU);
    out[1] = (uint8_t)((v >> 8) & 0xFFU);
    out[2] = (uint8_t)((v >> 16) & 0xFFU);
    out[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t out[8], uint64_t v)
{
    unsigned int i;
    for (i = 0U; i < 8U; i++) {
        out[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

static void fill_seq(uint8_t *dst, size_t len, uint8_t base, uint8_t step)
{
    size_t i;
    for (i = 0U; i < len; i++) {
        dst[i] = (uint8_t)(base + i * step);
    }
}

static void init_fixture(void)
{
    size_t i;
    memset(&g_fix, 0, sizeof(g_fix));
    fill_seq(g_fix.pid, 32U, 0x10U, 3U);
    memcpy(g_fix.id0, "party0", 6U);
    memcpy(g_fix.id1, "party1", 6U);
    fill_seq(g_fix.nonce0, 32U, 0x21U, 5U);
    fill_seq(g_fix.nonce1, 32U, 0x73U, 7U);
    g_fix.att = 0x01020304U;
    g_fix.sender = 1U;
    fill_seq(g_fix.mu, 64U, 0x30U, 1U);
    fill_seq(g_fix.ctilde44, 32U, 0x44U, 3U);
    tpc_oracle_ctx_r2(g_fix.ctx_r2, g_fix.pid, g_fix.att, g_fix.ctilde44,
                      32U);
    g_fix.ctx_off[0] = 0x04U;
    memcpy(g_fix.ctx_off + 1, g_fix.pid, 32U);
    put_le32(g_fix.ctx_off + 33, 7U);
    put_le32(g_fix.ctx_off + 37, 2U);
    fill_seq(g_fix.krel, 32U, 0x55U, 9U);
    fill_seq(g_fix.seed32, 32U, 0x61U, 11U);
    fill_seq(g_fix.seed16, 16U, 0x71U, 13U);
    g_fix.label9[0] = 0x03U;
    put_le32(g_fix.label9 + 1, 5U);
    put_le32(g_fix.label9 + 5, 1U);
    memcpy(g_fix.label12, "tinyot-check", 12U);
    g_fix.ctr = 0x0123456789ABCDEFULL;
    g_fix.bat = 17U;
    g_fix.row = 42U;
    g_fix.run = 9U;
    g_fix.zq_dom = 0x80000001U;
    g_fix.ot_k = 19U;
    g_fix.rep = 5U;
    g_fix.leaf_idx = 37U;
    fill_seq(g_fix.share32, 32U, 0x82U, 3U);
    fill_seq(g_fix.xored32, 32U, 0x94U, 5U);
    fill_seq(g_fix.salt16, 16U, 0xA2U, 7U);
    fill_seq(g_fix.dig32, 32U, 0xB3U, 9U);
    fill_seq(g_fix.blk16, 16U, 0xC1U, 11U);
    for (i = 0U; i < 4U; i++) {
        g_fix.blocks4[i] = tpc_block128_from_u64(
            0x0102030405060708ULL + i, 0x1122334455667788ULL ^ (i * 17U));
        tpc_block128_store_le(g_fix.blocks4_le + 16U * i,
                              g_fix.blocks4[i]);
    }
    for (i = 0U; i < 4U * TPC_GR_DEG; i++) {
        g_fix.gr_elems4[i] = (uint16_t)(0x0100U + i * 31U);
        g_fix.gr_elems4_le[2U * i] = (uint8_t)(g_fix.gr_elems4[i] & 0xFFU);
        g_fix.gr_elems4_le[2U * i + 1U] =
            (uint8_t)(g_fix.gr_elems4[i] >> 8);
    }
    for (i = 0U; i < 4U; i++) {
        g_fix.zq_elems4[i] = (uint32_t)(123456U + i * 98765U);
        put_le32(g_fix.zq_elems4_le + 4U * i, g_fix.zq_elems4[i]);
    }
    for (i = 0U; i < 4U; i++) {
        fill_seq(g_fix.f68_vals4 + 9U * i, 9U, (uint8_t)(0xD0U + i * 11U),
                 3U);
        /* Top 4 bits of byte 8 are masked to zero for F_68 elements. */
        g_fix.f68_vals4[9U * i + 8U] &= 0x0FU;
    }
}

typedef enum {
    F_CONST_U8 = 0,
    F_PID,
    F_LEN0_U32,
    F_ID0,
    F_LEN1_U32,
    F_ID1,
    F_NONCE0,
    F_NONCE1,
    F_ATT_U32,
    F_SENDER_U8,
    F_MU,
    F_CTILDE44,
    F_CTX_R2,
    F_CTX_OFF,
    F_KREL,
    F_SEED32,
    F_SEED16,
    F_LABEL9,
    F_LABEL12,
    F_CTR_U64,
    F_BAT_U32,
    F_ROW_U32,
    F_RUN_U32,
    F_ZQ_DOM_U32,
    F_OT_K_U32,
    F_REP_U8,
    F_LEAF_IDX_U8,
    F_SHARE32,
    F_XORED32,
    F_SALT16,
    F_DIG32,
    F_BLK16,
    F_BLOCKS4,
    F_GR_ELEMS4,
    F_ZQ_ELEMS4,
    F_F68_VALS4
} field_kind_t;

typedef struct {
    field_kind_t kind;
    size_t width;
    uint8_t cval;
} field_spec_t;

static size_t emit_field(uint8_t *dst, const field_spec_t *f)
{
    switch (f->kind) {
        case F_CONST_U8:
            dst[0] = f->cval;
            return 1U;
        case F_PID:
            memcpy(dst, g_fix.pid, 32U);
            return 32U;
        case F_LEN0_U32:
            put_le32(dst, (uint32_t)sizeof(g_fix.id0));
            return 4U;
        case F_ID0:
            memcpy(dst, g_fix.id0, sizeof(g_fix.id0));
            return sizeof(g_fix.id0);
        case F_LEN1_U32:
            put_le32(dst, (uint32_t)sizeof(g_fix.id1));
            return 4U;
        case F_ID1:
            memcpy(dst, g_fix.id1, sizeof(g_fix.id1));
            return sizeof(g_fix.id1);
        case F_NONCE0:
            memcpy(dst, g_fix.nonce0, 32U);
            return 32U;
        case F_NONCE1:
            memcpy(dst, g_fix.nonce1, 32U);
            return 32U;
        case F_ATT_U32:
            put_le32(dst, g_fix.att);
            return 4U;
        case F_SENDER_U8:
            dst[0] = g_fix.sender;
            return 1U;
        case F_MU:
            memcpy(dst, g_fix.mu, 64U);
            return 64U;
        case F_CTILDE44:
            memcpy(dst, g_fix.ctilde44, 32U);
            return 32U;
        case F_CTX_R2:
            memcpy(dst, g_fix.ctx_r2, sizeof(g_fix.ctx_r2));
            return sizeof(g_fix.ctx_r2);
        case F_CTX_OFF:
            memcpy(dst, g_fix.ctx_off, sizeof(g_fix.ctx_off));
            return sizeof(g_fix.ctx_off);
        case F_KREL:
            memcpy(dst, g_fix.krel, 32U);
            return 32U;
        case F_SEED32:
            memcpy(dst, g_fix.seed32, 32U);
            return 32U;
        case F_SEED16:
            memcpy(dst, g_fix.seed16, 16U);
            return 16U;
        case F_LABEL9:
            memcpy(dst, g_fix.label9, 9U);
            return 9U;
        case F_LABEL12:
            memcpy(dst, g_fix.label12, 12U);
            return 12U;
        case F_CTR_U64:
            put_le64(dst, g_fix.ctr);
            return 8U;
        case F_BAT_U32:
            put_le32(dst, g_fix.bat);
            return 4U;
        case F_ROW_U32:
            put_le32(dst, g_fix.row);
            return 4U;
        case F_RUN_U32:
            put_le32(dst, g_fix.run);
            return 4U;
        case F_ZQ_DOM_U32:
            put_le32(dst, g_fix.zq_dom);
            return 4U;
        case F_OT_K_U32:
            put_le32(dst, g_fix.ot_k);
            return 4U;
        case F_REP_U8:
            dst[0] = g_fix.rep;
            return 1U;
        case F_LEAF_IDX_U8:
            dst[0] = g_fix.leaf_idx;
            return 1U;
        case F_SHARE32:
            memcpy(dst, g_fix.share32, 32U);
            return 32U;
        case F_XORED32:
            memcpy(dst, g_fix.xored32, 32U);
            return 32U;
        case F_SALT16:
            memcpy(dst, g_fix.salt16, 16U);
            return 16U;
        case F_DIG32:
            memcpy(dst, g_fix.dig32, 32U);
            return 32U;
        case F_BLK16:
            memcpy(dst, g_fix.blk16, 16U);
            return 16U;
        case F_BLOCKS4:
            memcpy(dst, g_fix.blocks4_le, sizeof(g_fix.blocks4_le));
            return sizeof(g_fix.blocks4_le);
        case F_GR_ELEMS4:
            memcpy(dst, g_fix.gr_elems4_le, sizeof(g_fix.gr_elems4_le));
            return sizeof(g_fix.gr_elems4_le);
        case F_ZQ_ELEMS4:
            memcpy(dst, g_fix.zq_elems4_le, sizeof(g_fix.zq_elems4_le));
            return sizeof(g_fix.zq_elems4_le);
        case F_F68_VALS4:
            memcpy(dst, g_fix.f68_vals4, sizeof(g_fix.f68_vals4));
            return sizeof(g_fix.f68_vals4);
        default:
            CHECK(0, "unknown field kind");
            return 0U;
    }
}

static size_t serialize_fields(uint8_t *buf, size_t cap,
                               const field_spec_t *fields, size_t nfields)
{
    size_t off = 0U;
    size_t i;
    for (i = 0U; i < nfields; i++) {
        size_t w;
        CHECK(off + fields[i].width <= cap, "reference buffer overflow");
        w = emit_field(buf + off, &fields[i]);
        CHECK(w == fields[i].width,
              "field width mismatch: emitted %zu, declared %zu", w,
              fields[i].width);
        off += w;
    }
    return off;
}

static void ref_tree_hash(uint8_t *out, size_t outlen, const uint8_t *hdr,
                          size_t hlen, const uint8_t *pay, size_t plen,
                          size_t *leaf_in_len_out, size_t *root_in_len_out)
{
    size_t lane_len = (plen + 3U) / 4U;
    uint8_t leaves[4][64];
    uint8_t len_le[8];
    uint8_t dom;
    tpc_shake256_t st;
    size_t j;
    size_t k;

    put_le64(len_le, (uint64_t)plen);
    for (j = 0U; j < 4U; j++) {
        uint8_t jb = (uint8_t)j;
        dom = TREE_DOM_LEAF;
        tpc_shake256_init(&st);
        tpc_shake256_absorb(&st, &dom, 1U);
        tpc_shake256_absorb(&st, hdr, hlen);
        tpc_shake256_absorb(&st, &jb, 1U);
        tpc_shake256_absorb(&st, len_le, 8U);
        for (k = 0U; k < lane_len; k++) {
            size_t idx = j * lane_len + k;
            uint8_t b = (idx < plen) ? pay[idx] : 0U;
            tpc_shake256_absorb(&st, &b, 1U);
        }
        tpc_shake256_finalize(&st);
        tpc_shake256_squeeze(&st, leaves[j], 64U);
        tpc_shake256_release(&st);
    }
    dom = TREE_DOM_ROOT;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, &dom, 1U);
    tpc_shake256_absorb(&st, hdr, hlen);
    tpc_shake256_absorb(&st, len_le, 8U);
    for (j = 0U; j < 4U; j++) {
        tpc_shake256_absorb(&st, leaves[j], 64U);
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, outlen);
    tpc_shake256_release(&st);

    if (leaf_in_len_out != NULL) {
        *leaf_in_len_out = 1U + hlen + 1U + 8U + lane_len;
    }
    if (root_in_len_out != NULL) {
        *root_in_len_out = 1U + hlen + 8U + 4U * 64U;
    }
}

/* ----------------------------------------------------- library callers --
 */

typedef void (*lib_fn_t)(uint8_t *out, size_t outlen);

static void lib_sid(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "sid outlen");
    tpc_oracle_sid(out, g_fix.id0, sizeof(g_fix.id0), g_fix.id1,
                   sizeof(g_fix.id1), g_fix.nonce0, g_fix.nonce1);
}

static void lib_dig(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "dig outlen");
    tpc_oracle_dig(out, g_fix.pid, g_fix.att, g_fix.sender, g_fix.mu,
                   g_fix.blocks4, 4U);
}

static void lib_mac_gr(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "mac_gr outlen");
    tpc_oracle_mac(out, g_fix.ctx_r2, sizeof(g_fix.ctx_r2), g_fix.sender,
                   g_fix.gr_elems4, 4U);
}

static void lib_rel(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "rel outlen");
    tpc_oracle_rel(out, g_fix.pid, g_fix.att, g_fix.ctilde44,
                   sizeof(g_fix.ctilde44), g_fix.blocks4, 4U);
}

static void lib_xof(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 64U, "xof outlen");
    tpc_oracle_xof(out, out + 16U, out + 32U, out + 48U, 16U, g_fix.pid,
                   g_fix.att, g_fix.krel);
}

#ifdef TPC_HAVE_OFFLINE
static void lib_row_bit(uint8_t *out, size_t outlen)
{
    tpc_test_off_row_hash(out, outlen, OFF_TAG_ROW_BIT, g_fix.pid,
                          g_fix.bat, g_fix.row, g_fix.sender, g_fix.blk16);
}

static void lib_row_chk(uint8_t *out, size_t outlen)
{
    tpc_test_off_row_hash(out, outlen, OFF_TAG_ROW_CHK, g_fix.pid,
                          g_fix.bat, g_fix.row, g_fix.sender, g_fix.blk16);
}

static void lib_eq_in(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "eq_in outlen");
    tpc_test_off_eq_in_hash(out, g_fix.pid, g_fix.bat, g_fix.f68_vals4,
                            4U);
}

static void lib_open(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "open outlen");
    tpc_test_off_open_hash(out, g_fix.ctx_off, g_fix.sender,
                           g_fix.blocks4_le, 4U);
}

static void lib_mac_zq(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "mac_zq outlen");
    tpc_test_off_zq_mac(out, g_fix.ctx_off, sizeof(g_fix.ctx_off),
                        g_fix.sender, g_fix.zq_elems4, 4U);
}

static void lib_exp(uint8_t *out, size_t outlen)
{
    off_exp(g_fix.seed32, g_fix.label9, sizeof(g_fix.label9), out, outlen);
}

static void lib_gmw_priv(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "gmw_priv outlen");
    tpc_test_gmw_priv_hash(out, g_fix.pid, g_fix.ctr, g_fix.sender,
                           g_fix.blk16);
}

static void lib_chk_com_0(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "chk_com_0 outlen");
    tpc_test_tinyot_chk_commit(out, g_fix.pid, g_fix.ctr, 0U, g_fix.salt16,
                               g_fix.dig32);
}

static void lib_chk_com_1(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "chk_com_1 outlen");
    tpc_test_tinyot_chk_commit(out, g_fix.pid, g_fix.ctr, 1U, g_fix.salt16,
                               g_fix.dig32);
}

static void lib_zk_gr(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "zk_gr outlen");
    tpc_test_off_link_zk_hash(out, g_fix.pid, g_fix.ctx_off, g_fix.sender,
                              g_fix.blocks4_le, 4U);
}

static void lib_zk_zq(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "zk_zq outlen");
    tpc_test_off_zq_zk_hash(out, g_fix.pid, g_fix.ctx_off, g_fix.sender,
                            g_fix.blocks4_le, 4U);
}

static void lib_zk_chal_gr(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 16U, "zk_chal_gr outlen");
    tpc_test_off_link_zk_chal(out, g_fix.pid, g_fix.seed32, g_fix.run);
}

static void lib_zk_chal_zq(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 16U, "zk_chal_zq outlen");
    tpc_test_off_zq_zk_chal(out, g_fix.pid, g_fix.seed32);
}

static void lib_chk_dig(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "chk_dig outlen");
    tpc_test_tinyot_chk_digest(out, g_fix.pid, g_fix.ctr, g_fix.blk16);
}

static void lib_vole_ggm_gr(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "vole_ggm_gr outlen");
    tpc_test_off_gr_ggm(out, g_fix.pid, g_fix.seed16);
}

static void lib_vole_leaf_gr(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "vole_leaf_gr outlen");
    tpc_test_off_gr_leaf_seed(out, g_fix.pid, g_fix.seed16, g_fix.sender,
                              g_fix.rep, g_fix.ctr);
}

static void lib_vole_ggm_zq(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "vole_ggm_zq outlen");
    tpc_test_off_zq_ggm(out, g_fix.pid, g_fix.seed16);
}

static void lib_vole_leaf_zq(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "vole_leaf_zq outlen");
    tpc_test_off_zq_leaf_seed(out, g_fix.pid, g_fix.seed16, g_fix.sender,
                              g_fix.rep, g_fix.ctr);
}

static void lib_vole_ot_gr(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 16U, "vole_ot_gr outlen");
    tpc_test_off_gr_ot_hash(out, g_fix.pid, g_fix.sender, g_fix.ot_k,
                            g_fix.blk16);
}

static void lib_vole_lhash_gr(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "vole_lhash_gr outlen");
    tpc_test_off_gr_leaf_hash(out, g_fix.pid, g_fix.sender, g_fix.rep,
                              g_fix.leaf_idx, g_fix.seed16);
}

static void lib_vole_ot_zq(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 16U, "vole_ot_zq outlen");
    tpc_test_off_zq_ot_hash(out, g_fix.pid, g_fix.sender, g_fix.ot_k,
                            g_fix.blk16);
}

static void lib_vole_lhash_zq(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "vole_lhash_zq outlen");
    tpc_test_off_zq_leaf_hash(out, g_fix.pid, g_fix.sender, g_fix.rep,
                              g_fix.leaf_idx, g_fix.seed16);
}

static void lib_coin_tinyot(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "coin_tinyot outlen");
    tpc_test_tinyot_coin_commit(out, g_fix.pid, g_fix.ctr, g_fix.share32);
}

static void lib_coin_gmw(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "coin_gmw outlen");
    tpc_test_gmw_coin_commit(out, g_fix.pid, g_fix.ctr, g_fix.share32);
}

static void lib_coin_off(uint8_t *out, size_t outlen)
{
    CHECK(outlen == 32U, "coin_off outlen");
    tpc_test_off_coin_commit(out, g_fix.pid, g_fix.ctr, g_fix.share32);
}

static void lib_coin_exp(uint8_t *out, size_t outlen)
{
    tpc_test_tinyot_coin_expand(out, outlen, g_fix.pid, g_fix.ctr,
                                g_fix.xored32, "tinyot-check");
}
#endif /* TPC_HAVE_OFFLINE */

/* --------------------------------------------------------- layout table -
 */

typedef struct {
    uint8_t tag;
    int sub_tag; /* -1 when unused */
    int is_tree; /* 1 = 4-way 0xF1/0xF2 tree hash; 0 = direct SHAKE256 */
    const char *name;
    const char *layout;
    size_t hdr_nfields;
    field_spec_t hdr_fields[MAX_FIELDS];
    size_t pay_nfields;
    field_spec_t pay_fields[2];
    size_t expected_in_len; /* direct input len, or tree header+payload */
    size_t expected_leaf_len; /* non-zero for tree-hashed entries */
    size_t expected_root_len; /* non-zero for tree-hashed entries */
    size_t out_len;
    lib_fn_t lib_fn;
} layout_entry_t;

static const layout_entry_t k_layouts[] = {
    {
        .tag = TPC_TAG_SID,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_SID",
        .layout = "tag(1) || len0(4) || id0(6) || len1(4) || id1(6) || "
                  "nonce0(32) || nonce1(32)",
        .hdr_nfields = 7U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_SID},
                {F_LEN0_U32, 4U, 0U},
                {F_ID0, 6U, 0U},
                {F_LEN1_U32, 4U, 0U},
                {F_ID1, 6U, 0U},
                {F_NONCE0, 32U, 0U},
                {F_NONCE1, 32U, 0U},
            },
        .expected_in_len = 85U,
        .out_len = 32U,
        .lib_fn = lib_sid,
    },
#ifdef TPC_HAVE_OFFLINE
    {
        .tag = OFF_TAG_ROW_BIT,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_ROW_BIT",
        .layout = "tag(1) || pid(32) || bat(4) || row(4) || party(1) || "
                  "block(16)",
        .hdr_nfields = 6U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_ROW_BIT},
                {F_PID, 32U, 0U},
                {F_BAT_U32, 4U, 0U},
                {F_ROW_U32, 4U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_BLK16, 16U, 0U},
            },
        .expected_in_len = 58U,
        .out_len = 2U,
        .lib_fn = lib_row_bit,
    },
    {
        .tag = OFF_TAG_ROW_CHK,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_ROW_CHK",
        .layout = "tag(1) || pid(32) || bat(4) || row(4) || party(1) || "
                  "block(16)",
        .hdr_nfields = 6U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_ROW_CHK},
                {F_PID, 32U, 0U},
                {F_BAT_U32, 4U, 0U},
                {F_ROW_U32, 4U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_BLK16, 16U, 0U},
            },
        .expected_in_len = 58U,
        .out_len = 9U,
        .lib_fn = lib_row_chk,
    },
    {
        .tag = OFF_TAG_EQ_IN,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_EQ_IN",
        .layout = "tag(1) || pid(32) || bat(4) || S[0..3](4*9)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_EQ_IN},
                {F_PID, 32U, 0U},
                {F_BAT_U32, 4U, 0U},
                {F_F68_VALS4, 36U, 0U},
            },
        .expected_in_len = 73U,
        .out_len = 32U,
        .lib_fn = lib_eq_in,
    },
    {
        .tag = OFF_TAG_OPEN,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_OPEN",
        .layout = "tag(1) || ctx(41) || sender(1) || macs[0..3](4*16)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_OPEN},
                {F_CTX_OFF, 41U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_BLOCKS4, 64U, 0U},
            },
        .expected_in_len = 107U,
        .out_len = 32U,
        .lib_fn = lib_open,
    },
#endif
    {
        .tag = TPC_TAG_DIG,
        .sub_tag = -1,
        .is_tree = 1,
        .name = "TPC_TAG_DIG (tree 0xF1/0xF2)",
        .layout = "H=[tag(1) || sid(32) || att(4) || sender(1) || "
                  "mu(64)]; P=macs[0..3](4*16)",
        .hdr_nfields = 5U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_DIG},
                {F_PID, 32U, 0U},
                {F_ATT_U32, 4U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_MU, 64U, 0U},
            },
        .pay_nfields = 1U,
        .pay_fields = {{F_BLOCKS4, 64U, 0U}},
        .expected_in_len = 166U,
        .expected_leaf_len = 128U,
        .expected_root_len = 367U,
        .out_len = 32U,
        .lib_fn = lib_dig,
    },
    {
        .tag = TPC_TAG_MAC,
        .sub_tag = -1,
        .is_tree = 1,
        .name = "TPC_TAG_MAC GR (tree 0xF1/0xF2)",
        .layout = "H=[tag(1) || ctx_r2(73) || sender(1)]; "
                  "P=elems[0..3](4*16)",
        .hdr_nfields = 3U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_MAC},
                {F_CTX_R2, 73U, 0U},
                {F_SENDER_U8, 1U, 0U},
            },
        .pay_nfields = 1U,
        .pay_fields = {{F_GR_ELEMS4, 64U, 0U}},
        .expected_in_len = 139U,
        .expected_leaf_len = 101U,
        .expected_root_len = 340U,
        .out_len = 32U,
        .lib_fn = lib_mac_gr,
    },
#ifdef TPC_HAVE_OFFLINE
    {
        .tag = TPC_TAG_MAC,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_MAC Z_q (direct)",
        .layout = "tag(1) || ctx(41) || sender(1) || elems[0..3](4*4)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_MAC},
                {F_CTX_OFF, 41U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_ZQ_ELEMS4, 16U, 0U},
            },
        .expected_in_len = 59U,
        .out_len = 32U,
        .lib_fn = lib_mac_zq,
    },
#endif
    {
        .tag = TPC_TAG_REL,
        .sub_tag = -1,
        .is_tree = 1,
        .name = "TPC_TAG_REL (tree 0xF1/0xF2)",
        .layout = "H=[tag(1) || sid(32) || att(4) || ctilde(32)]; "
                  "P=sig[0..3](4*16)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_REL},
                {F_PID, 32U, 0U},
                {F_ATT_U32, 4U, 0U},
                {F_CTILDE44, 32U, 0U},
            },
        .pay_nfields = 1U,
        .pay_fields = {{F_BLOCKS4, 64U, 0U}},
        .expected_in_len = 133U,
        .expected_leaf_len = 95U,
        .expected_root_len = 334U,
        .out_len = 32U,
        .lib_fn = lib_rel,
    },
    {
        .tag = TPC_TAG_XOF,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_XOF",
        .layout = "tag(1) || sid(32) || att(4) || krel(32)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_XOF},
                {F_PID, 32U, 0U},
                {F_ATT_U32, 4U, 0U},
                {F_KREL, 32U, 0U},
            },
        .expected_in_len = 69U,
        .out_len = 64U,
        .lib_fn = lib_xof,
    },
#ifdef TPC_HAVE_OFFLINE
    {
        .tag = OFF_TAG_EXP,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_EXP",
        .layout = "tag(1) || seed(32) || label(9)",
        .hdr_nfields = 3U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_EXP},
                {F_SEED32, 32U, 0U},
                {F_LABEL9, 9U, 0U},
            },
        .expected_in_len = 42U,
        .out_len = 32U,
        .lib_fn = lib_exp,
    },
    {
        .tag = TPC_TAG_GMW_PRIV,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_GMW_PRIV",
        .layout = "tag(1) || pid(32) || ctr(8) || party(1) || acc(16)",
        .hdr_nfields = 5U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_GMW_PRIV},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_BLK16, 16U, 0U},
            },
        .expected_in_len = 58U,
        .out_len = 32U,
        .lib_fn = lib_gmw_priv,
    },
    {
        .tag = TPC_TAG_CHK_COM_0,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_CHK_COM_0",
        .layout = "tag(1) || pid(32) || ctr(8) || role=0(1) || salt(16) "
                  "|| dig(32)",
        .hdr_nfields = 6U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_CHK_COM_0},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_CONST_U8, 1U, 0U},
                {F_SALT16, 16U, 0U},
                {F_DIG32, 32U, 0U},
            },
        .expected_in_len = 90U,
        .out_len = 32U,
        .lib_fn = lib_chk_com_0,
    },
    {
        .tag = TPC_TAG_CHK_COM_1,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_CHK_COM_1",
        .layout = "tag(1) || pid(32) || ctr(8) || role=1(1) || salt(16) "
                  "|| dig(32)",
        .hdr_nfields = 6U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_CHK_COM_1},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_CONST_U8, 1U, 1U},
                {F_SALT16, 16U, 0U},
                {F_DIG32, 32U, 0U},
            },
        .expected_in_len = 90U,
        .out_len = 32U,
        .lib_fn = lib_chk_com_1,
    },
    {
        .tag = OFF_TAG_ZK,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_ZK (link GR)",
        .layout = "tag(1) || pid(32) || ctx(41) || prover(1) || "
                  "t[0..3](4*16)",
        .hdr_nfields = 5U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_ZK},
                {F_PID, 32U, 0U},
                {F_CTX_OFF, 41U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_BLOCKS4, 64U, 0U},
            },
        .expected_in_len = 139U,
        .out_len = 32U,
        .lib_fn = lib_zk_gr,
    },
    {
        .tag = OFF_TAG_ZK,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_ZK (keygen Z_q)",
        .layout = "tag(1) || pid(32) || ctx(41) || prover(1) || "
                  "t[0..3](4*16)",
        .hdr_nfields = 5U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_ZK},
                {F_PID, 32U, 0U},
                {F_CTX_OFF, 41U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_BLOCKS4, 64U, 0U},
            },
        .expected_in_len = 139U,
        .out_len = 32U,
        .lib_fn = lib_zk_zq,
    },
    {
        .tag = OFF_TAG_ZK_CHAL,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_ZK_CHAL (link GR)",
        .layout = "tag(1) || pid(32) || seed(32) || run(4)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_ZK_CHAL},
                {F_PID, 32U, 0U},
                {F_SEED32, 32U, 0U},
                {F_RUN_U32, 4U, 0U},
            },
        .expected_in_len = 69U,
        .out_len = 16U,
        .lib_fn = lib_zk_chal_gr,
    },
    {
        .tag = OFF_TAG_ZK_CHAL,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_ZK_CHAL (keygen Z_q)",
        .layout = "tag(1) || pid(32) || seed(32) || dom=0x80000001(4)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_ZK_CHAL},
                {F_PID, 32U, 0U},
                {F_SEED32, 32U, 0U},
                {F_ZQ_DOM_U32, 4U, 0U},
            },
        .expected_in_len = 69U,
        .out_len = 16U,
        .lib_fn = lib_zk_chal_zq,
    },
    {
        .tag = TPC_TAG_CHK_DIG,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_CHK_DIG",
        .layout = "tag(1) || pid(32) || ctr(8) || t(16)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_CHK_DIG},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_BLK16, 16U, 0U},
            },
        .expected_in_len = 57U,
        .out_len = 32U,
        .lib_fn = lib_chk_dig,
    },
    {
        .tag = OFF_TAG_VOLE_PRG,
        .sub_tag = OFF_SUB_GGM,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_PRG (sub 0x00 GGM GR)",
        .layout = "tag(1) || pid(32) || sub=0x00(1) || seed(16)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_PRG},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, OFF_SUB_GGM},
                {F_SEED16, 16U, 0U},
            },
        .expected_in_len = 50U,
        .out_len = 32U,
        .lib_fn = lib_vole_ggm_gr,
    },
    {
        .tag = OFF_TAG_VOLE_PRG,
        .sub_tag = OFF_SUB_LEAF_EXPAND,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_PRG (sub 0x01 leaf GR)",
        .layout = "tag(1) || pid(32) || sub=0x01(1) || leaf(16) || "
                  "prover(1) || rep(1) || ctr(8)",
        .hdr_nfields = 7U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_PRG},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, OFF_SUB_LEAF_EXPAND},
                {F_SEED16, 16U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_REP_U8, 1U, 0U},
                {F_CTR_U64, 8U, 0U},
            },
        .expected_in_len = 60U,
        .out_len = 32U,
        .lib_fn = lib_vole_leaf_gr,
    },
    {
        .tag = OFF_TAG_VOLE_PRG,
        .sub_tag = 0x02,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_PRG (sub 0x02 GGM Z_q)",
        .layout = "tag(1) || pid(32) || sub=0x02(1) || seed(16)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_PRG},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, 0x02U},
                {F_SEED16, 16U, 0U},
            },
        .expected_in_len = 50U,
        .out_len = 32U,
        .lib_fn = lib_vole_ggm_zq,
    },
    {
        .tag = OFF_TAG_VOLE_PRG,
        .sub_tag = 0x03,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_PRG (sub 0x03 leaf Z_q)",
        .layout = "tag(1) || pid(32) || sub=0x03(1) || leaf(16) || "
                  "prover(1) || rep(1) || ctr(8)",
        .hdr_nfields = 7U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_PRG},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, 0x03U},
                {F_SEED16, 16U, 0U},
                {F_SENDER_U8, 1U, 0U},
                {F_REP_U8, 1U, 0U},
                {F_CTR_U64, 8U, 0U},
            },
        .expected_in_len = 60U,
        .out_len = 32U,
        .lib_fn = lib_vole_leaf_zq,
    },
    {
        .tag = OFF_TAG_VOLE_HASH,
        .sub_tag = OFF_SUB_OT,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_HASH (sub 0x00 OT GR)",
        .layout = "tag(1) || pid(32) || sub=0x00(1) || sender(1) || k(4) "
                  "|| x(16)",
        .hdr_nfields = 6U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_HASH},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, OFF_SUB_OT},
                {F_SENDER_U8, 1U, 0U},
                {F_OT_K_U32, 4U, 0U},
                {F_BLK16, 16U, 0U},
            },
        .expected_in_len = 55U,
        .out_len = 16U,
        .lib_fn = lib_vole_ot_gr,
    },
    {
        .tag = OFF_TAG_VOLE_HASH,
        .sub_tag = OFF_SUB_LEAF_HASH,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_HASH (sub 0x01 leaf GR)",
        .layout = "tag(1) || pid(32) || sub=0x01(1) || prover(1) || "
                  "rep(1) || idx(1) || leaf(16)",
        .hdr_nfields = 7U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_HASH},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, OFF_SUB_LEAF_HASH},
                {F_SENDER_U8, 1U, 0U},
                {F_REP_U8, 1U, 0U},
                {F_LEAF_IDX_U8, 1U, 0U},
                {F_SEED16, 16U, 0U},
            },
        .expected_in_len = 53U,
        .out_len = 32U,
        .lib_fn = lib_vole_lhash_gr,
    },
    {
        .tag = OFF_TAG_VOLE_HASH,
        .sub_tag = 0x02,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_HASH (sub 0x02 OT Z_q)",
        .layout = "tag(1) || pid(32) || sub=0x02(1) || sender(1) || k(4) "
                  "|| x(16)",
        .hdr_nfields = 6U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_HASH},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, 0x02U},
                {F_SENDER_U8, 1U, 0U},
                {F_OT_K_U32, 4U, 0U},
                {F_BLK16, 16U, 0U},
            },
        .expected_in_len = 55U,
        .out_len = 16U,
        .lib_fn = lib_vole_ot_zq,
    },
    {
        .tag = OFF_TAG_VOLE_HASH,
        .sub_tag = 0x03,
        .is_tree = 0,
        .name = "OFF_TAG_VOLE_HASH (sub 0x03 leaf Z_q)",
        .layout = "tag(1) || pid(32) || sub=0x03(1) || prover(1) || "
                  "rep(1) || idx(1) || leaf(16)",
        .hdr_nfields = 7U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_VOLE_HASH},
                {F_PID, 32U, 0U},
                {F_CONST_U8, 1U, 0x03U},
                {F_SENDER_U8, 1U, 0U},
                {F_REP_U8, 1U, 0U},
                {F_LEAF_IDX_U8, 1U, 0U},
                {F_SEED16, 16U, 0U},
            },
        .expected_in_len = 53U,
        .out_len = 32U,
        .lib_fn = lib_vole_lhash_zq,
    },
    {
        .tag = TPC_TAG_COIN,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_COIN (tinyot)",
        .layout = "tag(1) || pid(32) || ctr(8) || share(32)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_COIN},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_SHARE32, 32U, 0U},
            },
        .expected_in_len = 73U,
        .out_len = 32U,
        .lib_fn = lib_coin_tinyot,
    },
    {
        .tag = TPC_TAG_COIN,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_COIN (gmw)",
        .layout = "tag(1) || pid(32) || ctr(8) || share(32)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_COIN},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_SHARE32, 32U, 0U},
            },
        .expected_in_len = 73U,
        .out_len = 32U,
        .lib_fn = lib_coin_gmw,
    },
    {
        .tag = OFF_TAG_COIN,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "OFF_TAG_COIN (offline)",
        .layout = "tag(1) || pid(32) || ctr(8) || share(32)",
        .hdr_nfields = 4U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, OFF_TAG_COIN},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_SHARE32, 32U, 0U},
            },
        .expected_in_len = 73U,
        .out_len = 32U,
        .lib_fn = lib_coin_off,
    },
    {
        .tag = TPC_TAG_COIN_EXP,
        .sub_tag = -1,
        .is_tree = 0,
        .name = "TPC_TAG_COIN_EXP",
        .layout = "tag(1) || pid(32) || ctr(8) || (s0^s1)(32) || "
                  "label(12)",
        .hdr_nfields = 5U,
        .hdr_fields =
            {
                {F_CONST_U8, 1U, TPC_TAG_COIN_EXP},
                {F_PID, 32U, 0U},
                {F_CTR_U64, 8U, 0U},
                {F_XORED32, 32U, 0U},
                {F_LABEL12, 12U, 0U},
            },
        .expected_in_len = 85U,
        .out_len = 16U,
        .lib_fn = lib_coin_exp,
    },
#endif
};

int main(int argc, char **argv)
{
    int verbose = 0;
    size_t i;
    size_t j;
    const size_t n = sizeof(k_layouts) / sizeof(k_layouts[0]);

    for (i = 1U; i < (size_t)argc; i++) {
        if (strcmp(argv[i], "-v") == 0) {
            verbose = 1;
        }
    }

    init_fixture();

    if (verbose) {
        printf("%-6s %-36s %-15s %s\n", "Tag", "Name", "Input Length",
               "Layout (field order and byte widths)");
        printf("%-6s %-36s %-15s %s\n", "------",
               "------------------------------------", "---------------",
               "----------------------------------------------------------"
               "--------");
    }

    for (i = 0U; i < n; i++) {
        const layout_entry_t *e = &k_layouts[i];
        uint8_t hdr[MAX_REF_IN];
        uint8_t pay[MAX_REF_IN];
        uint8_t ref_out[MAX_REF_OUT];
        uint8_t lib_out[MAX_REF_OUT];
        size_t hlen;
        size_t plen = 0U;

        /* Verify tree-hash domain bytes never collide with any tag. */
        CHECK(e->tag != TREE_DOM_LEAF && e->tag != TREE_DOM_ROOT,
              "%s collides with tree-hash framing bytes 0xF1/0xF2",
              e->name);

        CHECK(e->hdr_nfields > 0U && e->hdr_fields[0].kind == F_CONST_U8 &&
                  e->hdr_fields[0].cval == e->tag,
              "%s first field must be its tag byte 0x%02X", e->name,
              (unsigned int)e->tag);

        hlen = serialize_fields(hdr, sizeof(hdr), e->hdr_fields,
                                e->hdr_nfields);
        if (e->is_tree) {
            size_t leaf_len = 0U;
            size_t root_len = 0U;
            plen = serialize_fields(pay, sizeof(pay), e->pay_fields,
                                    e->pay_nfields);
            CHECK(hlen + plen == e->expected_in_len,
                  "%s total H+P length %zu != expected %zu", e->name,
                  hlen + plen, e->expected_in_len);
            ref_tree_hash(ref_out, e->out_len, hdr, hlen, pay, plen,
                          &leaf_len, &root_len);
            CHECK(leaf_len == e->expected_leaf_len,
                  "%s tree leaf length %zu != expected %zu", e->name,
                  leaf_len, e->expected_leaf_len);
            CHECK(root_len == e->expected_root_len,
                  "%s tree root length %zu != expected %zu", e->name,
                  root_len, e->expected_root_len);
        } else {
            CHECK(hlen == e->expected_in_len,
                  "%s input length %zu != expected %zu", e->name, hlen,
                  e->expected_in_len);
            tpc_shake256(ref_out, e->out_len, hdr, hlen);
        }

        memset(lib_out, 0, sizeof(lib_out));
        e->lib_fn(lib_out, e->out_len);
        CHECK(
            memcmp(ref_out, lib_out, e->out_len) == 0,
            "%s (0x%02X): library output disagrees with reference layout",
            e->name, (unsigned int)e->tag);

        if (verbose) {
            char len_str[32];
            if (e->is_tree) {
                snprintf(len_str, sizeof(len_str), "%zu/%zu B*",
                         e->expected_leaf_len, e->expected_root_len);
            } else {
                snprintf(len_str, sizeof(len_str), "%zu B",
                         e->expected_in_len);
            }
            printf("0x%02X   %-36s %-15s %s\n", (unsigned int)e->tag,
                   e->name, len_str, e->layout);
        }
    }

    if (verbose) {
        printf("0x%02X   %-36s %-15s %s\n", (unsigned int)TREE_DOM_LEAF,
               "TREE_DOM_LEAF (4-way tree leaf)", "10+H+ceil(L/4)",
               "0xF1(1) || H(hlen) || lane_j(1) || L(8) || "
               "lane_j_bytes(ceil(L/4)) -> 64 B");
        printf("0x%02X   %-36s %-15s %s\n", (unsigned int)TREE_DOM_ROOT,
               "TREE_DOM_ROOT (4-way tree root)", "265+H",
               "0xF2(1) || H(hlen) || L(8) || leaves[0..3](4*64) -> 32 B");
        printf(
            "\n* Tree-hashed entries show leaf_in / root_in lengths for "
            "4-element representative payloads (L = 64 B, lane = 16 B)."
            "\n");
    }

    /* Domain-separation check across all direct entries: identical
     * (tag, sub_tag) is allowed only when the byte layout is identical
     * (shared coin commit, ZK hash, and ZK challenge). */
    for (i = 0U; i < n; i++) {
        for (j = i + 1U; j < n; j++) {
            const layout_entry_t *a = &k_layouts[i];
            const layout_entry_t *b = &k_layouts[j];
            if (a->is_tree != b->is_tree) {
                /* Tree-hashed calls start with 0xF1/0xF2, direct calls
                 * start with tag byte (verified disjoint above). */
                continue;
            }
            if (a->tag == b->tag && a->sub_tag == b->sub_tag) {
                CHECK(a->expected_in_len == b->expected_in_len &&
                          a->out_len == b->out_len,
                      "tag collision with incompatible layout: %s vs %s "
                      "(tag 0x%02X)",
                      a->name, b->name, (unsigned int)a->tag);
            }
        }
    }

    printf(
        "test_layouts: PASS (%zu domain-tagged hash entries + 0xF1/0xF2 "
        "verified)\n",
        n);
    return 0;
}
