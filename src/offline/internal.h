/*
 * Internal state and helpers of the preprocessing module.
 */

#ifndef TPC_OFFLINE_INTERNAL_H
#define TPC_OFFLINE_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "bool/gmw.h"
#include "gf.h"
#include "offline.h"
#include "prg.h"

/* Oracle domain tags of the preprocessing (first input byte). */
#define OFF_TAG_ROW_BIT 0x10U
#define OFF_TAG_ROW_CHK 0x11U
#define OFF_TAG_EQ_IN 0x12U
#define OFF_TAG_OPEN 0x13U
#define OFF_TAG_EXP 0x30U
/*
 * Tags of the sub-protocols (zero-knowledge proofs, subspace VOLE, coin
 * tossing), kept apart from the tags above; each is followed by pid.
 * A sub-label byte after pid separates the uses of one tag.
 */
#define OFF_TAG_ZK 0x48U
#define OFF_TAG_ZK_CHAL 0x49U
#define OFF_TAG_VOLE_PRG 0x4CU
#define OFF_TAG_VOLE_HASH 0x4DU
#define OFF_TAG_COIN 0x4EU
#define OFF_SUB_GGM 0x00U
#define OFF_SUB_LEAF_EXPAND 0x01U
#define OFF_SUB_OT 0x00U
#define OFF_SUB_LEAF_HASH 0x01U

/* Opening context kinds. */
#define OFF_CTX_FLAGS 0x01U
#define OFF_CTX_ROWS 0x03U
#define OFF_CTX_LINK 0x04U
#define OFF_CTX_LINK_Q 0x05U
#define OFF_CTX_KEYGEN 0x06U
#define OFF_CTX_LEN (1U + 32U + 8U)

/* Number of GGM leaves (the key set of GR(2^n, 8)). */
#define OFF_LEAVES 256U

/* An authenticated wire as held by one party (see tinyot.h). */
typedef struct {
    tpc_gf_t mac;
    tpc_gf_t key;
    uint8_t bit;
} aw_t;

struct tpc_off {
    const tpc_params_t *p;
    uint8_t id;
    tpc_net_t *net;
    tpc_tinyot_t *bo;
    tpc_gf_t delta;
    uint8_t pid[32];
    tpc_prg_t prg;
    int dead;
    unsigned sec;
    size_t triple_batch;
#ifdef TPC_TESTING
    int allow_small_batch_for_tests;
    size_t test_pool_shortfall;
#endif

    /* AND triples of the current bucketing batch. */
    tpc_triples_t pool;
    size_t pool_pos;
    size_t pool_discarded;
    int pool_discard_hold;
    int lanes_active;

    /* Sequence numbers: groups, table-gate batches, consistency runs,
     * attempts. grp_open counts the groups whose circuits are evaluated
     * and whose commitments and table gates have not run yet. */
    uint32_t grp;
    uint32_t grp_open;
    uint32_t bat;
    uint32_t run;
    uint32_t next_att;
    uint64_t coin_ctr;

    /* Loaded preprocessing circuits (cached per pairing). */
    char *netlist_dir;
    int circ_loaded;
    tpc_gmw_circuit_t z_circ;
    tpc_gmw_circuit_t w_circ;

    /* Commitments: keys Lambda (as verifier), own leaves (as prover),
     * the peer's leaves but the Lambda-th (as verifier), and the number
     * of values extended so far in each direction. */
    uint8_t lambda[TPC_MAC_REPS];
    uint8_t *leaf_p;
    uint8_t *leaf_v;
    uint64_t ext_ctr;

    tpc_off_meter_t meter[TPC_OFF_NCAT];
    int cur;
    tpc_off_meter_t snap;

#ifdef TPC_TESTING
    tpc_off_fault_t fault;
    size_t fault_index;
#endif
};

/* ---------------------------------------------------------- session -- */

int off_fail(tpc_off_t *o);
/*
 * Start of a preparation group, before it sends anything: charge the
 * group to the lifetime limit of the pairing, in this context and in the
 * party record (and its state log). Returns 0, or -1 if the limit is
 * reached or the count cannot be stored; the caller then ends the pairing.
 */
int off_group_begin(tpc_off_t *o, tpc_party_t *P);
void off_meter_begin(tpc_off_t *o, tpc_off_cat_t c);
void off_meter_end(tpc_off_t *o);
void off_meter_ands(tpc_off_t *o, tpc_off_cat_t c, uint64_t n);
int off_exchange(tpc_off_t *o, const void *s, size_t slen, void *r,
                 size_t rlen);
int off_send(tpc_off_t *o, const void *s, size_t len);
int off_recv(tpc_off_t *o, void *r, size_t len);
#ifdef TPC_TESTING
/* Fault of the given kind armed? Clears it when it fires. */
int off_fault(tpc_off_t *o, tpc_off_fault_t f, size_t *index);
#endif

/* Public coin: a 32-byte seed. */
int off_coin(tpc_off_t *o, uint8_t seed[32]);
/* Exp(seed, label): len bytes. */
void off_exp(const uint8_t seed[32], const uint8_t *label, size_t lablen,
             uint8_t *out, size_t len);
/* Label: kind byte and two u32 indices. */
void off_label(uint8_t out[9], uint8_t kind, uint32_t a, uint32_t b);
/* Opening context: kind, pid, two u32 indices. */
void off_ctx(const tpc_off_t *o, uint8_t out[OFF_CTX_LEN], uint8_t kind,
             uint32_t a, uint32_t b);

/* Bits (one byte each) to packed and back. */
void off_pack(uint8_t *out, const uint8_t *bits, size_t n);
void off_unpack(uint8_t *bits, const uint8_t *in, size_t n);
static inline uint8_t off_getbit(const uint8_t *packed, size_t i)
{
    return (uint8_t)((packed[i >> 3] >> (i & 7U)) & 1U);
}

/* Wire helpers. */
static inline tpc_gf_t gf_load(const tpc_gf128_t *x)
{
    tpc_gf_t r;
    r.lo = x->w[0];
    r.hi = x->w[1];
    return r;
}
static inline void gf_store(tpc_gf128_t *x, tpc_gf_t v)
{
    x->w[0] = v.lo;
    x->w[1] = v.hi;
}
static inline aw_t aw_get(const tpc_abits_t *x, size_t i)
{
    aw_t w;
    w.bit = x->bit[i];
    w.mac = gf_load(&x->mac[i]);
    w.key = gf_load(&x->key[i]);
    return w;
}
static inline void aw_put(tpc_abits_t *x, size_t i, aw_t w)
{
    x->bit[i] = w.bit;
    gf_store(&x->mac[i], w.mac);
    gf_store(&x->key[i], w.key);
}
static inline aw_t aw_xor(aw_t a, aw_t b)
{
    aw_t r;
    r.bit = (uint8_t)(a.bit ^ b.bit);
    r.mac = tpc_gf_xor(a.mac, b.mac);
    r.key = tpc_gf_xor(a.key, b.key);
    return r;
}
static inline aw_t aw_sel(unsigned int t, aw_t a)
{
    aw_t r;
    r.bit = (uint8_t)(a.bit & t);
    r.mac = tpc_gf_sel(t, a.mac);
    r.key = tpc_gf_sel(t, a.key);
    return r;
}
static inline aw_t aw_zero(void)
{
    aw_t r;
    r.bit = 0U;
    r.mac.lo = r.mac.hi = 0U;
    r.key.lo = r.key.hi = 0U;
    return r;
}
/* Add the public bit t; the constant goes to P_0's share. */
static inline aw_t aw_addc(const tpc_off_t *o, aw_t a, unsigned int t)
{
    if (o->id == 0U) {
        a.bit = (uint8_t)(a.bit ^ (t & 1U));
    } else {
        a.key = tpc_gf_xor(a.key, tpc_gf_sel(t, o->delta));
    }
    return a;
}
/* Delta*-share: sigma^0 xor sigma^1 = x (Delta_0 xor Delta_1). */
static inline tpc_gf_t aw_sigma(const tpc_off_t *o, aw_t a)
{
    return tpc_gf_xor(tpc_gf_xor(a.key, a.mac),
                      tpc_gf_sel(a.bit, o->delta));
}

/*
 * CheckedOpen of n wires under the opening context ctx: both parties send
 * their shares and a hash of their MACs; out[k] receives the value.
 */
int off_checked_open(tpc_off_t *o, const uint8_t ctx[OFF_CTX_LEN],
                     size_t n, const aw_t *w, uint8_t *out);

/* Ensure at least n triples are available in o->pool (refilling once). */
int off_pool_ensure(tpc_off_t *o, size_t n);
/* Reclaim physical pages of already-consumed triples in o->pool. */
void off_pool_discard_consumed(tpc_off_t *o);
/* Return freed heap pages to the OS when supported. */
void off_trim_heap(void);
/* Non-optimizable memory zeroization. */
void off_zeroize(void *ptr, size_t len);
/* Allocate/free large zeroed buffers backed by mmap on Linux (wiped on
 * free). */
void *off_large_alloc(size_t bytes);
void off_large_free(void *ptr, size_t bytes);

/* n AND gates z = x y with triples of the pool (openings queued for the
 * backend's MAC check). */
int off_and(tpc_off_t *o, tpc_off_cat_t cat, size_t n, const aw_t *x,
            const aw_t *y, aw_t *z);
/* Batched MAC check of all queued openings. */
int off_check(tpc_off_t *o, tpc_off_cat_t cat);

/* Equality test of 32-byte inputs: *equal = 1 iff both inputs agree.
 * When `pre_abits` is non-NULL, consumes its 256 random authenticated bits
 * instead of drawing fresh COTs. */
int off_equal(tpc_off_t *o, const uint8_t in[32], int *equal);
int off_equal_with_abits(tpc_off_t *o, const uint8_t in[32],
                         const tpc_abits_t *pre_abits, int *equal);

/* ------------------------------------------------- commitments (GR) -- */

/* One-time key setup of the commitments in both directions. */
int off_gr_init(tpc_off_t *o);

/*
 * Commit to m own values x (n bits). Outputs: own MACs
 * mac[rep][m][TPC_GR_DEG] and keys on the peer's m values
 * key[rep][m][TPC_GR_DEG]. Both parties commit m values.
 */
int off_gr_commit(tpc_off_t *o, size_t m, const uint16_t *x, uint16_t *mac,
                  uint16_t *key);

/*
 * Consistency run for both provers on m committed values: values (own),
 * own MACs and keys on the peer's commitments (layout as above), and the
 * bits of both parties' values (wire j n + b is bit b of value j) as held
 * by this party.
 */
int off_link(tpc_off_t *o, size_t m, const uint16_t *x,
             const uint16_t *mac, const uint16_t *key,
             const tpc_abits_t bits[2]);

/* ------------------------------------------------------ table gates -- */

/*
 * Input-independent preprocessing of Pi_Outer (steps 1 to 7: row COTs,
 * row products, coin chi, keyed checks, F_Eq, and bijection coin pi).
 */
typedef struct {
    uint32_t bat;
    size_t g;
    size_t M;
    unsigned int l;
    unsigned int lB;
    size_t sc_bytes;
    tpc_abits_t row_a;
    tpc_abits_t row_b;
    tpc_gf_t *sc;
    uint32_t *rme;
    uint32_t *pi;
} off_tables_pre_t;

/* Compute one-hot vectors (E, Tlo, Thi) for g gates; optionally run check.
 */
int off_tables_onehot(tpc_off_t *o, size_t g, const tpc_abits_t *alpha,
                      aw_t *E, aw_t *Tlo, aw_t *Thi, int do_check);
/* Pi_Outer step 1 (random authenticated bits for rows; pure backend COT).
 */
int off_tables_step1_cots(tpc_off_t *o, size_t g, off_tables_pre_t *st);
/* Pi_Outer steps 2 to 7 (independent of alpha and K; optional pre-drawn
 * 256 random abits for F_Eq). */
int off_tables_steps2to7(tpc_off_t *o, off_tables_pre_t *st,
                         const tpc_abits_t *eq_abits);
/* Pi_Outer steps 1 to 7 (independent of alpha and K). */
int off_tables_pre(tpc_off_t *o, size_t g, off_tables_pre_t *st);
/* Pi_Outer steps 8 to 11 using precomputed (E, Tlo, Thi) and `st`. */
int off_tables_post(tpc_off_t *o, size_t g, aw_t *E, aw_t *Tlo, aw_t *Thi,
                    const tpc_abits_t *kbit, off_tables_pre_t *st,
                    tpc_block128_t *out, tpc_attempt_data_t **ad,
                    size_t A);
void off_tables_pre_release(off_tables_pre_t *st);

/*
 * Table strings of g = A * G gates: alpha (g (n - 1) wires), K (g wires).
 * When `ad != NULL`, allocates `A` attempt slabs only after temporary row
 * buffers are released and writes each attempt's G * D strings directly
 * into `ad[a]->table`. Otherwise writes all g * D strings contiguously to
 * `out`.
 */
int off_tables(tpc_off_t *o, size_t g, const tpc_abits_t *alpha,
               const tpc_abits_t *kbit, tpc_block128_t *out,
               tpc_attempt_data_t **ad, size_t A);

/* -------------------------------------------------- circuit netlists --
 */

int off_load_circuit_file(const tpc_off_t *o, const char *subdir,
                          const char *name, tpc_gmw_circuit_t *out);

#endif /* TPC_OFFLINE_INTERNAL_H */
