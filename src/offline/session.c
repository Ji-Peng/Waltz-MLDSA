/*
 * Preprocessing session: pairing setup, byte counters, transport, public
 * coins, checked openings, AND gates on authenticated bits and the
 * equality test.
 */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#    define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#    include <sys/mman.h>
#    include <unistd.h>
#endif
#ifdef __GLIBC__
#    include <malloc.h>
#endif

#include "internal.h"
#include "oracle.h"
#ifdef TPC_TESTING
#    include "testing.h"
#endif

#define POOL_MIN 1024U

/* ---------------------------------------------------------- helpers -- */

static int system_random(uint8_t *out, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got;
    if (f == NULL) {
        return -1;
    }
    got = fread(out, 1U, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

static void put_u32(uint8_t *o, uint32_t v)
{
    o[0] = (uint8_t)(v & 0xFFU);
    o[1] = (uint8_t)((v >> 8) & 0xFFU);
    o[2] = (uint8_t)((v >> 16) & 0xFFU);
    o[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_u64(uint8_t *o, uint64_t v)
{
    unsigned int i;
    for (i = 0U; i < 8U; i++) {
        o[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

void off_pack(uint8_t *out, const uint8_t *bits, size_t n)
{
    size_t i;
    memset(out, 0, (n + 7U) / 8U);
    for (i = 0U; i < n; i++) {
        out[i >> 3] =
            (uint8_t)(out[i >> 3] | ((bits[i] & 1U) << (i & 7U)));
    }
}

void off_unpack(uint8_t *bits, const uint8_t *in, size_t n)
{
    size_t i;
    for (i = 0U; i < n; i++) {
        bits[i] = off_getbit(in, i);
    }
}

void off_label(uint8_t out[9], uint8_t kind, uint32_t a, uint32_t b)
{
    out[0] = kind;
    put_u32(out + 1, a);
    put_u32(out + 5, b);
}

void off_ctx(const tpc_off_t *o, uint8_t out[OFF_CTX_LEN], uint8_t kind,
             uint32_t a, uint32_t b)
{
    out[0] = kind;
    memcpy(out + 1, o->pid, 32U);
    put_u32(out + 33, a);
    put_u32(out + 37, b);
}

/* ---------------------------------------------------------- meters --- */

static void snapshot(const tpc_off_t *o, tpc_off_meter_t *m)
{
    tpc_tinyot_stats_t st;
    memset(m, 0, sizeof(*m));
    m->sent = o->net->total_bytes_sent;
    m->recv = o->net->total_bytes_recv;
    m->sync_rtts = o->net->sync_rtts;
    m->exchanges = o->net->exchanges;
    m->recv_after_send = o->net->recv_after_send;
    m->recv_calls = o->net->recv_calls;
    if (o->bo != NULL) {
        tpc_tinyot_get_stats(o->bo, &st);
        m->cot_sent = st.cot_sent;
        m->cot_recv = st.cot_recv;
        m->cots = st.cot_count;
        m->cot_sync_rtts = st.cot_sync_rtts;
        m->cot_recv_after_send = st.cot_recv_after_send;
        m->cot_recv_calls = st.cot_recv_calls;
        m->cot_ferret_refills = st.cot_ferret_refills;
    }
    m->ns = tpc_net_mux_now_ns(o->net);
}

void off_meter_begin(tpc_off_t *o, tpc_off_cat_t c)
{
    o->cur = (int)c;
    snapshot(o, &o->snap);
}

void off_meter_end(tpc_off_t *o)
{
    tpc_off_meter_t now;
    tpc_off_meter_t *m;
    if (o->cur < 0) {
        return;
    }
    snapshot(o, &now);
    m = &o->meter[o->cur];
    m->sent += now.sent - o->snap.sent;
    m->recv += now.recv - o->snap.recv;
    m->sync_rtts += now.sync_rtts - o->snap.sync_rtts;
    m->exchanges += now.exchanges - o->snap.exchanges;
    m->recv_after_send += now.recv_after_send - o->snap.recv_after_send;
    m->recv_calls += now.recv_calls - o->snap.recv_calls;
    m->cot_sent += now.cot_sent - o->snap.cot_sent;
    m->cot_recv += now.cot_recv - o->snap.cot_recv;
    m->cots += now.cots - o->snap.cots;
    m->cot_sync_rtts += now.cot_sync_rtts - o->snap.cot_sync_rtts;
    m->cot_recv_after_send +=
        now.cot_recv_after_send - o->snap.cot_recv_after_send;
    m->cot_recv_calls += now.cot_recv_calls - o->snap.cot_recv_calls;
    m->cot_ferret_refills +=
        now.cot_ferret_refills - o->snap.cot_ferret_refills;
    m->ns += now.ns - o->snap.ns;
    o->cur = -1;
}

void off_meter_ands(tpc_off_t *o, tpc_off_cat_t c, uint64_t n)
{
    o->meter[c].ands += n;
}

void tpc_off_get_meters(const tpc_off_t *o, tpc_off_meter_t *out)
{
    memcpy(out, o->meter, sizeof(o->meter));
}

void tpc_off_reset_meters(tpc_off_t *o)
{
    memset(o->meter, 0, sizeof(o->meter));
}

const char *tpc_off_cat_name(tpc_off_cat_t c)
{
    static const char *const names[TPC_OFF_NCAT] = {
        "setup",       "key commit",    "AND triples",  "GMW circuits",
        "range flags", "one-hot ANDs",  "row COTs",     "row products",
        "row checks",  "equality test", "row openings", "coins",
        "mask inputs", "mask commits",  "link masks",   "link openings",
        "link proofs"};
    return ((unsigned)c < TPC_OFF_NCAT) ? names[c] : "?";
}

/* -------------------------------------------------------- transport -- */

int off_fail(tpc_off_t *o)
{
    o->dead = 1;
    off_meter_end(o);
    return -1;
}

int off_group_begin(tpc_off_t *o, tpc_party_t *P)
{
    if (o->grp >= TPC_MAX_PREP_GROUPS || tpc_party_begin_group(P) != 0) {
        return -1;
    }
    o->grp++;
    return 0;
}

int off_exchange(tpc_off_t *o, const void *s, size_t slen, void *r,
                 size_t rlen)
{
    if (o->dead || tpc_net_exchange(o->net, s, slen, r, rlen) != 0) {
        return -1;
    }
    return 0;
}

int off_send(tpc_off_t *o, const void *s, size_t len)
{
    return (o->dead || tpc_net_send(o->net, s, len) != 0) ? -1 : 0;
}

int off_recv(tpc_off_t *o, void *r, size_t len)
{
    return (o->dead || tpc_net_recv(o->net, r, len) != 0) ? -1 : 0;
}

#ifdef TPC_TESTING
int off_fault(tpc_off_t *o, tpc_off_fault_t f, size_t *index)
{
    if (o->fault != f) {
        return 0;
    }
    if (index != NULL) {
        *index = o->fault_index;
    }
    o->fault = TPC_OFF_FAULT_NONE;
    return 1;
}

void tpc_off_inject_fault(tpc_off_t *o, tpc_off_fault_t f, size_t index)
{
    o->fault = f;
    o->fault_index = index;
}
#endif

/* ------------------------------------------------------------ coins -- */

void off_exp(const uint8_t seed[32], const uint8_t *label, size_t lablen,
             uint8_t *out, size_t len)
{
    tpc_shake256_t st;
    uint8_t tag = OFF_TAG_EXP;
    tpc_shake256_init(&st);
    tpc_shake256_absorb(&st, &tag, 1U);
    tpc_shake256_absorb(&st, seed, 32U);
    tpc_shake256_absorb(&st, label, lablen);
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, len);
    tpc_shake256_release(&st);
}

static void off_coin_commit(uint8_t out[32], const uint8_t pid[32],
                            uint64_t ctr, const uint8_t share[32])
{
    uint8_t in[1 + 32 + 8 + 32];
    in[0] = OFF_TAG_COIN;
    memcpy(in + 1, pid, 32U);
    put_u64(in + 33, ctr);
    memcpy(in + 41, share, 32U);
    tpc_shake256(out, 32U, in, sizeof(in));
}

#ifdef TPC_TESTING
void tpc_test_off_coin_commit(uint8_t out[32], const uint8_t pid[32],
                              uint64_t ctr, const uint8_t share[32])
{
    off_coin_commit(out, pid, ctr, share);
}
#endif

/*
 * Commit-and-open of two 32-byte contributions: P_0 commits, P_1 answers
 * in the clear, P_0 opens; the seed is the XOR of both.
 */
int off_coin(tpc_off_t *o, uint8_t seed[32])
{
    uint8_t mine[32];
    uint8_t theirs[32];
    uint8_t com[32];
    uint64_t ctr;
    size_t i;
    tpc_off_cat_t saved = (tpc_off_cat_t)o->cur;
    int had = o->cur >= 0;
    if (had) {
        off_meter_end(o);
    }
    off_meter_begin(o, TPC_OFF_COIN);
    tpc_prg_bytes(&o->prg, mine, 32U);
    ctr =
        (o->bo != NULL) ? tpc_tinyot_next_coin_ctr(o->bo) : o->coin_ctr++;
    if (o->id == 0U) {
        off_coin_commit(com, o->pid, ctr, mine);
        if (off_send(o, com, 32U) != 0 || off_recv(o, theirs, 32U) != 0 ||
            off_send(o, mine, 32U) != 0) {
            return off_fail(o);
        }
    } else {
        uint8_t chk[32];
        if (off_recv(o, com, 32U) != 0 || off_send(o, mine, 32U) != 0 ||
            off_recv(o, theirs, 32U) != 0) {
            return off_fail(o);
        }
        off_coin_commit(chk, o->pid, ctr, theirs);
        if (memcmp(chk, com, 32U) != 0) {
            return off_fail(o);
        }
    }
    for (i = 0U; i < 32U; i++) {
        seed[i] = (uint8_t)(mine[i] ^ theirs[i]);
    }
    off_meter_end(o);
    if (had) {
        off_meter_begin(o, saved);
    }
    return 0;
}

/* --------------------------------------------------- checked opening --
 */

static void open_hash_begin(tpc_shake256_t *st,
                            const uint8_t ctx[OFF_CTX_LEN], uint8_t sender)
{
    uint8_t hdr[1 + OFF_CTX_LEN + 1];
    hdr[0] = OFF_TAG_OPEN;
    memcpy(hdr + 1, ctx, OFF_CTX_LEN);
    hdr[1 + OFF_CTX_LEN] = sender;
    tpc_shake256_init(st);
    tpc_shake256_absorb(st, hdr, sizeof(hdr));
}

#ifdef TPC_TESTING
void tpc_test_off_open_hash(uint8_t out[32], const uint8_t ctx[41],
                            uint8_t sender, const uint8_t *macs_le,
                            size_t n)
{
    tpc_shake256_t st;
    open_hash_begin(&st, ctx, sender);
    if (n > 0U) {
        tpc_shake256_absorb(&st, macs_le, 16U * n);
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, out, 32U);
    tpc_shake256_release(&st);
}
#endif

int off_checked_open(tpc_off_t *o, const uint8_t ctx[OFF_CTX_LEN],
                     size_t n, const aw_t *w, uint8_t *out)
{
    size_t nb = (n + 7U) / 8U;
    uint8_t *sbuf = (uint8_t *)malloc(nb + 32U);
    uint8_t *rbuf = (uint8_t *)malloc(nb + 32U);
    uint8_t hbuf[256 * 16];
    uint8_t h[32];
    tpc_shake256_t st;
    size_t k;
#ifdef TPC_TESTING
    size_t fi;
#endif
    int rc = -1;
    if (sbuf == NULL || rbuf == NULL) {
        goto done;
    }
    memset(sbuf, 0, nb);
    open_hash_begin(&st, ctx, o->id);
    k = 0U;
    while (k < n) {
        size_t c = (n - k < 256U) ? (n - k) : 256U;
        size_t i;
        for (i = 0U; i < c; i++) {
            size_t idx = k + i;
            sbuf[idx >> 3] =
                (uint8_t)(sbuf[idx >> 3] | (w[idx].bit << (idx & 7U)));
            tpc_block128_store_le(
                hbuf + 16U * i,
                tpc_block128_from_u64(w[idx].mac.lo, w[idx].mac.hi));
        }
        tpc_shake256_absorb(&st, hbuf, 16U * c);
        k += c;
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, sbuf + nb, 32U);
    tpc_shake256_release(&st);
#ifdef TPC_TESTING
    if (off_fault(o, TPC_OFF_FAULT_ROW_OPEN, &fi) && n > 0U) {
        fi %= n;
        sbuf[fi >> 3] = (uint8_t)(sbuf[fi >> 3] ^ (1U << (fi & 7U)));
    }
#endif
    if (off_exchange(o, sbuf, nb + 32U, rbuf, nb + 32U) != 0) {
        goto done;
    }
    open_hash_begin(&st, ctx, (uint8_t)(1U - o->id));
    k = 0U;
    while (k < n) {
        size_t c = (n - k < 256U) ? (n - k) : 256U;
        size_t i;
        for (i = 0U; i < c; i++) {
            size_t idx = k + i;
            uint8_t pb = off_getbit(rbuf, idx);
            tpc_gf_t mk = tpc_gf_xor(w[idx].key, tpc_gf_sel(pb, o->delta));
            out[idx] = (uint8_t)(w[idx].bit ^ pb);
            tpc_block128_store_le(hbuf + 16U * i,
                                  tpc_block128_from_u64(mk.lo, mk.hi));
        }
        tpc_shake256_absorb(&st, hbuf, 16U * c);
        k += c;
    }
    tpc_shake256_finalize(&st);
    tpc_shake256_squeeze(&st, h, 32U);
    tpc_shake256_release(&st);
    if (memcmp(h, rbuf + nb, 32U) != 0) {
        goto done;
    }
    rc = 0;
done:
    free(sbuf);
    free(rbuf);
    return rc;
}

/* -------------------------------------------------------- AND gates -- */

int off_pool_ensure(tpc_off_t *o, size_t n)
{
    if (o->pool.n - o->pool_pos < n) {
        size_t want = o->triple_batch > n ? o->triple_batch : n;
        tpc_off_cat_t saved = (tpc_off_cat_t)o->cur;
        int had = o->cur >= 0;
        int rc;
        if (want < POOL_MIN) {
            want = POOL_MIN;
        }
#ifdef TPC_TESTING
        if (o->sec >= 64U && !o->allow_small_batch_for_tests &&
            want < TPC_OFF_MIN_BATCH_SEC64) {
            want = TPC_OFF_MIN_BATCH_SEC64;
        }
#else
        if (o->sec >= 64U && want < TPC_OFF_MIN_BATCH_SEC64) {
            want = TPC_OFF_MIN_BATCH_SEC64;
        }
#endif
        if (o->lanes_active) {
            return off_fail(o);
        }
        tpc_triples_release(&o->pool);
        if (had) {
            off_meter_end(o);
        }
        off_meter_begin(o, TPC_OFF_TRIPLES);
        rc = tpc_tinyot_triples(o->bo, want, o->sec, &o->pool);
        off_meter_end(o);
        if (had) {
            off_meter_begin(o, saved);
        }
        if (rc != 0) {
            return -1;
        }
        off_meter_ands(o, TPC_OFF_TRIPLES, want);
        o->pool_pos = 0U;
        o->pool_discarded = 0U;
    }
    return 0;
}

void off_pool_discard_consumed(tpc_off_t *o)
{
    if (o == NULL || o->pool.n == 0U || o->pool_discard_hold > 0 ||
        o->lanes_active) {
        return;
    }
    if (o->pool_pos >= o->pool.n) {
        tpc_triples_release(&o->pool);
        o->pool_pos = 0U;
        o->pool_discarded = 0U;
    } else if (o->pool_pos > o->pool_discarded) {
        tpc_triples_discard_range(&o->pool, 0U, o->pool_pos);
        o->pool_discarded = o->pool_pos;
    }
}

void off_trim_heap(void)
{
#ifdef __GLIBC__
    (void)malloc_trim(0U);
#endif
}

void off_zeroize(void *ptr, size_t len)
{
    if (ptr != NULL && len > 0U) {
        memset(ptr, 0, len);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
        volatile uint8_t *p = (volatile uint8_t *)ptr;
        size_t i;
        for (i = 0U; i < len; i++) {
            p[i] = 0U;
        }
#endif
    }
}

#define OFF_LARGE_MMAP_MIN (1U << 20)

void *off_large_alloc(size_t bytes)
{
    if (bytes == 0U) {
        bytes = 64U;
    }
#if defined(__linux__)
    if (bytes >= OFF_LARGE_MMAP_MIN) {
        long ps = sysconf(_SC_PAGESIZE);
        size_t page = (ps > 0) ? (size_t)ps : 4096U;
        size_t len = (bytes + page - 1U) & ~(page - 1U);
        void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        return (p == MAP_FAILED) ? NULL : p;
    }
#endif
    return calloc(1U, bytes);
}

void off_large_free(void *ptr, size_t bytes)
{
    if (ptr == NULL) {
        return;
    }
    if (bytes == 0U) {
        bytes = 64U;
    }
    off_zeroize(ptr, bytes);
#if defined(__linux__)
    if (bytes >= OFF_LARGE_MMAP_MIN) {
        long ps = sysconf(_SC_PAGESIZE);
        size_t page = (ps > 0) ? (size_t)ps : 4096U;
        size_t len = (bytes + page - 1U) & ~(page - 1U);
        (void)munmap(ptr, len);
        return;
    }
#endif
    free(ptr);
}

static int pool_take(tpc_off_t *o, size_t n, size_t *start)
{
    if (off_pool_ensure(o, n) != 0) {
        return -1;
    }
    *start = o->pool_pos;
    o->pool_pos += n;
    return 0;
}

int off_and(tpc_off_t *o, tpc_off_cat_t cat, size_t n, const aw_t *x,
            const aw_t *y, aw_t *z)
{
    tpc_abits_t de;
    uint8_t *v = NULL;
    size_t s0;
    size_t k;
#ifdef TPC_TESTING
    size_t fi;
#endif
    int rc = -1;
    if (n == 0U) {
        return 0;
    }
    if (pool_take(o, n, &s0) != 0) {
        return -1;
    }
    off_meter_ands(o, cat, n);
    if (tpc_abits_alloc(&de, 2U * n) != 0) {
        return -1;
    }
    v = (uint8_t *)malloc(2U * n);
    if (v == NULL) {
        goto done;
    }
    for (k = 0U; k < n; k++) {
        aw_t a = aw_get(&o->pool.a, s0 + k);
        aw_t b = aw_get(&o->pool.b, s0 + k);
        aw_put(&de, 2U * k, aw_xor(x[k], a));
        aw_put(&de, 2U * k + 1U, aw_xor(y[k], b));
    }
#ifdef TPC_TESTING
    if (off_fault(o, TPC_OFF_FAULT_ONEHOT, &fi)) {
        fi %= 2U * n;
        de.mac[fi].w[0] ^= 4U;
    }
#endif
    if (tpc_tinyot_open(o->bo, &de, v) != 0) {
        goto done;
    }
    for (k = 0U; k < n; k++) {
        aw_t a = aw_get(&o->pool.a, s0 + k);
        aw_t b = aw_get(&o->pool.b, s0 + k);
        aw_t c = aw_get(&o->pool.c, s0 + k);
        unsigned int d = v[2U * k];
        unsigned int e = v[2U * k + 1U];
        aw_t r = aw_xor(c, aw_xor(aw_sel(d, b), aw_sel(e, a)));
        z[k] = aw_addc(o, r, d & e);
    }
    rc = 0;
done:
    tpc_abits_release(&de);
    free(v);
    off_pool_discard_consumed(o);
    return rc;
}

int off_check(tpc_off_t *o, tpc_off_cat_t cat)
{
    (void)cat;
    return tpc_tinyot_check(o->bo);
}

/* ------------------------------------------------------------ input -- */

static int off_input_with_abits(tpc_off_t *o, size_t n,
                                const uint8_t *own_bits,
                                const tpc_abits_t *pre_abits,
                                tpc_abits_t out[2])
{
    tpc_abits_t gen;
    const tpc_abits_t *x;
    uint8_t *sb = NULL;
    uint8_t *rb = NULL;
    size_t nb = (n + 7U) / 8U;
    unsigned int me = o->id;
    unsigned int peer = 1U - me;
    size_t k;
    int rc = -1;
    memset(&gen, 0, sizeof(gen));
    memset(out, 0, 2U * sizeof(tpc_abits_t));
    if (o->dead) {
        return -1;
    }
    if (pre_abits != NULL) {
        if (pre_abits->n < n) {
            return off_fail(o);
        }
        x = pre_abits;
    } else {
        if (tpc_tinyot_abits(o->bo, n, &gen) != 0) {
            return off_fail(o);
        }
        x = &gen;
    }
    if (tpc_abits_alloc(&out[0], n) != 0 ||
        tpc_abits_alloc(&out[1], n) != 0) {
        goto done;
    }
    sb = (uint8_t *)calloc(nb + 1U, 1U);
    rb = (uint8_t *)calloc(nb + 1U, 1U);
    if (sb == NULL || rb == NULL) {
        goto done;
    }
    for (k = 0U; k < n; k++) {
        uint8_t d = (uint8_t)((own_bits[k] ^ x->bit[k]) & 1U);
        sb[k >> 3] = (uint8_t)(sb[k >> 3] | (d << (k & 7U)));
    }
    if (off_exchange(o, sb, nb, rb, nb) != 0) {
        goto done;
    }
    for (k = 0U; k < n; k++) {
        /* own input: own share is the value, peer's share is 0 */
        out[me].bit[k] = (uint8_t)(own_bits[k] & 1U);
        out[me].mac[k] = x->mac[k];
        /* peer's input: key shifted by the peer's correction */
        gf_store(&out[peer].key[k],
                 tpc_gf_xor(gf_load(&x->key[k]),
                            tpc_gf_sel(off_getbit(rb, k), o->delta)));
    }
    rc = 0;
done:
    tpc_abits_release(&gen);
    free(sb);
    free(rb);
    if (rc != 0) {
        tpc_abits_release(&out[0]);
        tpc_abits_release(&out[1]);
        return off_fail(o);
    }
    return 0;
}

int tpc_off_input(tpc_off_t *o, size_t n, const uint8_t *own_bits,
                  tpc_abits_t out[2])
{
    return off_input_with_abits(o, n, own_bits, NULL, out);
}

/* --------------------------------------------------- equality test -- */

int off_equal_with_abits(tpc_off_t *o, const uint8_t in[32],
                         const tpc_abits_t *pre_abits, int *equal)
{
    uint8_t bits[256];
    tpc_abits_t w[2];
    aw_t *cur = NULL;
    aw_t *nxt = NULL;
    tpc_abits_t res;
    uint8_t v = 0U;
    size_t len = 256U;
    size_t k;
    int rc = -1;
    for (k = 0U; k < 256U; k++) {
        bits[k] = (uint8_t)((in[k >> 3] >> (k & 7U)) & 1U);
    }
    if (off_input_with_abits(o, 256U, bits, pre_abits, w) != 0) {
        return -1;
    }
    cur = (aw_t *)malloc(256U * sizeof(aw_t));
    nxt = (aw_t *)malloc(128U * sizeof(aw_t));
    memset(&res, 0, sizeof(res));
    if (cur == NULL || nxt == NULL) {
        goto done;
    }
    /* e_k = 1 xor x0_k xor x1_k: 1 iff the bits agree */
    for (k = 0U; k < 256U; k++) {
        cur[k] =
            aw_addc(o, aw_xor(aw_get(&w[0], k), aw_get(&w[1], k)), 1U);
    }
    while (len > 1U) {
        size_t h = len / 2U;
        if (off_and(o, TPC_OFF_EQ, h, cur, cur + h, nxt) != 0) {
            goto done;
        }
        memcpy(cur, nxt, h * sizeof(aw_t));
        len = h;
    }
    if (tpc_abits_alloc(&res, 1U) != 0) {
        goto done;
    }
    aw_put(&res, 0U, cur[0]);
    if (tpc_tinyot_open(o->bo, &res, &v) != 0 ||
        tpc_tinyot_check(o->bo) != 0) {
        goto done;
    }
    *equal = v;
    rc = 0;
done:
    tpc_abits_release(&w[0]);
    tpc_abits_release(&w[1]);
    tpc_abits_release(&res);
    free(cur);
    free(nxt);
    return rc;
}

int off_equal(tpc_off_t *o, const uint8_t in[32], int *equal)
{
    return off_equal_with_abits(o, in, NULL, equal);
}

/* ------------------------------------------------------- lifecycle -- */

tpc_off_t *tpc_off_new(const tpc_params_t *p, uint8_t id, tpc_net_t *net,
                       const tpc_off_opts_t *opts)
{
    tpc_off_t *o;
    uint8_t seed[32];
    uint8_t nonce[2][32];
    tpc_gf128_t d;
    static const uint8_t id0[] = {'p', 'a', 'r', 't', 'y', '0'};
    static const uint8_t id1[] = {'p', 'a', 'r', 't', 'y', '1'};
    if (p == NULL || id > 1U || net == NULL) {
        return NULL;
    }
    o = (tpc_off_t *)calloc(1U, sizeof(*o));
    if (o == NULL) {
        return NULL;
    }
    o->p = p;
    o->id = id;
    o->net = net;
    o->cur = -1;
    o->sec = (opts != NULL && opts->sec != 0U) ? opts->sec : 64U;
#ifdef TPC_TESTING
    o->allow_small_batch_for_tests = 0;
#endif
    if (opts != NULL && opts->triple_batch != 0U) {
        o->triple_batch = opts->triple_batch;
    } else if (o->sec >= 64U) {
        o->triple_batch = TPC_OFF_MIN_BATCH_SEC64;
    } else {
        o->triple_batch = POOL_MIN;
    }
    if (o->sec >= 64U && o->triple_batch < TPC_OFF_MIN_BATCH_SEC64) {
        o->triple_batch = TPC_OFF_MIN_BATCH_SEC64;
    }
    if (opts != NULL && opts->netlist_dir != NULL &&
        opts->netlist_dir[0] != '\0') {
        size_t dlen = strlen(opts->netlist_dir);
        o->netlist_dir = (char *)malloc(dlen + 1U);
        if (o->netlist_dir == NULL) {
            free(o);
            return NULL;
        }
        memcpy(o->netlist_dir, opts->netlist_dir, dlen + 1U);
    }
    if (system_random(seed, sizeof(seed)) != 0) {
        free(o);
        return NULL;
    }
    tpc_prg_init(&o->prg, seed, 0x707265706172ULL);
    memset(seed, 0, sizeof(seed));

    off_meter_begin(o, TPC_OFF_SETUP);
    tpc_prg_bytes(&o->prg, nonce[id], 32U);
    if (off_exchange(o, nonce[id], 32U, nonce[1U - id], 32U) != 0) {
        goto fail;
    }
    tpc_oracle_sid(o->pid, id0, sizeof(id0), id1, sizeof(id1), nonce[0],
                   nonce[1]);
    o->bo = tpc_tinyot_new_with_pid((int)id, net, o->pid);
    if (o->bo == NULL) {
        goto fail;
    }
    tpc_tinyot_delta(o->bo, &d);
    o->delta = gf_load(&d);
    if (off_gr_init(o) != 0) {
        goto fail;
    }
    off_meter_end(o);
    return o;
fail:
    off_meter_end(o);
    tpc_off_free(o);
    return NULL;
}

void tpc_off_free(tpc_off_t *o)
{
    if (o == NULL) {
        return;
    }
    if (o->circ_loaded) {
        tpc_gmw_circuit_free(&o->z_circ);
        tpc_gmw_circuit_free(&o->w_circ);
    }
    free(o->netlist_dir);
    tpc_triples_release(&o->pool);
    if (o->bo != NULL) {
        tpc_tinyot_free(o->bo);
    }
    if (o->leaf_p != NULL) {
        memset(o->leaf_p, 0, TPC_MAC_REPS * OFF_LEAVES * 16U);
        free(o->leaf_p);
    }
    if (o->leaf_v != NULL) {
        memset(o->leaf_v, 0, TPC_MAC_REPS * OFF_LEAVES * 16U);
        free(o->leaf_v);
    }
    tpc_prg_release(&o->prg);
    memset(o, 0, sizeof(*o));
    free(o);
}

int tpc_off_dead(const tpc_off_t *o)
{
    return o == NULL || o->dead;
}

void tpc_off_delta(const tpc_off_t *o, tpc_block128_t *delta)
{
    *delta = tpc_block128_from_u64(o->delta.lo, o->delta.hi);
}

size_t tpc_off_triple_batch(const tpc_off_t *o)
{
    return (o != NULL) ? o->triple_batch : 0U;
}

#ifdef TPC_TESTING
void tpc_test_off_allow_small_batch(tpc_off_t *o, size_t batch)
{
    if (o == NULL) {
        return;
    }
    if (batch > 0U) {
        o->allow_small_batch_for_tests = 1;
        o->triple_batch = batch;
    } else {
        o->allow_small_batch_for_tests = 0;
        if (o->sec >= 64U && o->triple_batch < TPC_OFF_MIN_BATCH_SEC64) {
            o->triple_batch = TPC_OFF_MIN_BATCH_SEC64;
        }
    }
}
void tpc_test_off_set_pool_shortfall(tpc_off_t *o, size_t shortfall)
{
    if (o != NULL) {
        o->test_pool_shortfall = shortfall;
    }
}
#endif

int tpc_off_bind_party(const tpc_off_t *o, tpc_party_t *P)
{
    if (o == NULL || P == NULL || o->dead || P->dead || P->p != o->p ||
        P->id != o->id) {
        return -1;
    }
    memcpy(P->pid, o->pid, 32U);
    P->delta = tpc_block128_from_u64(o->delta.lo, o->delta.hi);
    memcpy(P->lambda, o->lambda, TPC_MAC_REPS);
    P->sec = o->sec;
    return 0;
}
