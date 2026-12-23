/*
 * Minimal stubs for linking pure-C preprocessing and GMW SIMD kernels into
 * test_simd_kernels without the C++ TinyOT backend.
 */

#include <stdlib.h>
#include <string.h>

#include "bool/tinyot.h"
#include "offline/internal.h"

void tpc_tinyot_pid(const tpc_tinyot_t *ctx, uint8_t pid[32])
{
    (void)ctx;
    (void)pid;
    abort();
}

uint64_t tpc_tinyot_next_chk_ctr(tpc_tinyot_t *ctx)
{
    (void)ctx;
    abort();
}

uint64_t tpc_tinyot_next_coin_ctr(tpc_tinyot_t *ctx)
{
    (void)ctx;
    abort();
}

void tpc_tinyot_delta(const tpc_tinyot_t *ctx, tpc_gf128_t *delta)
{
    (void)ctx;
    (void)delta;
    abort();
}

int tpc_tinyot_abits(tpc_tinyot_t *ctx, size_t n, tpc_abits_t *out)
{
    (void)ctx;
    (void)n;
    (void)out;
    abort();
}

int tpc_tinyot_cots_stream_halves(tpc_tinyot_t *ctx, size_t n,
                                  tpc_cot_half_sink_fn sink,
                                  void *sink_ctx)
{
    (void)ctx;
    (void)n;
    (void)sink;
    (void)sink_ctx;
    abort();
}

int tpc_tinyot_base_rot(tpc_tinyot_t *ctx, size_t n, uint8_t *choice,
                        tpc_gf128_t *k0, tpc_gf128_t *k1,
                        tpc_gf128_t *recv_k)
{
    (void)ctx;
    (void)n;
    (void)choice;
    (void)k0;
    (void)k1;
    (void)recv_k;
    abort();
}

int tpc_tinyot_triples(tpc_tinyot_t *ctx, size_t n, unsigned sec,
                       tpc_triples_t *out)
{
    (void)ctx;
    (void)n;
    (void)sec;
    (void)out;
    abort();
}

int tpc_tinyot_open(tpc_tinyot_t *ctx, const tpc_abits_t *x, uint8_t *out)
{
    (void)ctx;
    (void)x;
    (void)out;
    abort();
}

int tpc_tinyot_check(tpc_tinyot_t *ctx)
{
    (void)ctx;
    abort();
}

size_t tpc_tinyot_pending_count(const tpc_tinyot_t *ctx)
{
    (void)ctx;
    return 0U;
}

int tpc_abits_alloc(tpc_abits_t *x, size_t n)
{
    x->n = n;
    x->bit = (uint8_t *)calloc(n > 0U ? n : 1U, 1U);
    x->mac = (tpc_gf128_t *)calloc(n > 0U ? n : 1U, sizeof(tpc_gf128_t));
    x->key = (tpc_gf128_t *)calloc(n > 0U ? n : 1U, sizeof(tpc_gf128_t));
    if (x->bit == NULL || x->mac == NULL || x->key == NULL) {
        tpc_abits_release(x);
        return -1;
    }
    return 0;
}

void tpc_abits_release(tpc_abits_t *x)
{
    free(x->bit);
    free(x->mac);
    free(x->key);
    x->bit = NULL;
    x->mac = NULL;
    x->key = NULL;
    x->n = 0U;
}

void tpc_triples_release(tpc_triples_t *t)
{
    tpc_abits_release(&t->a);
    tpc_abits_release(&t->b);
    tpc_abits_release(&t->c);
    t->n = 0U;
}

int off_fail(tpc_off_t *o)
{
    (void)o;
    return -1;
}

void off_meter_begin(tpc_off_t *o, tpc_off_cat_t c)
{
    (void)o;
    (void)c;
}

void off_meter_end(tpc_off_t *o)
{
    (void)o;
}

void off_meter_ands(tpc_off_t *o, tpc_off_cat_t c, uint64_t n)
{
    (void)o;
    (void)c;
    (void)n;
}

int off_exchange(tpc_off_t *o, const void *s, size_t slen, void *r,
                 size_t rlen)
{
    return tpc_net_exchange(o->net, s, slen, r, rlen);
}

int off_send(tpc_off_t *o, const void *s, size_t len)
{
    (void)o;
    (void)s;
    (void)len;
    abort();
}

int off_recv(tpc_off_t *o, void *r, size_t len)
{
    (void)o;
    (void)r;
    (void)len;
    abort();
}

#ifdef TPC_TESTING
int off_fault(tpc_off_t *o, tpc_off_fault_t f, size_t *index)
{
    (void)o;
    (void)f;
    (void)index;
    return 0;
}
#endif

int off_coin(tpc_off_t *o, uint8_t seed[32])
{
    (void)o;
    (void)seed;
    abort();
}

void off_exp(const uint8_t seed[32], const uint8_t *label, size_t lablen,
             uint8_t *out, size_t len)
{
    (void)seed;
    (void)label;
    (void)lablen;
    (void)out;
    (void)len;
    abort();
}

void off_label(uint8_t out[9], uint8_t kind, uint32_t a, uint32_t b)
{
    (void)out;
    (void)kind;
    (void)a;
    (void)b;
    abort();
}

void off_ctx(const tpc_off_t *o, uint8_t out[OFF_CTX_LEN], uint8_t kind,
             uint32_t a, uint32_t b)
{
    (void)o;
    (void)out;
    (void)kind;
    (void)a;
    (void)b;
    abort();
}

void off_pack(uint8_t *out, const uint8_t *bits, size_t n)
{
    (void)out;
    (void)bits;
    (void)n;
    abort();
}

void off_unpack(uint8_t *bits, const uint8_t *in, size_t n)
{
    (void)bits;
    (void)in;
    (void)n;
    abort();
}

int off_and(tpc_off_t *o, tpc_off_cat_t cat, size_t n, const aw_t *x,
            const aw_t *y, aw_t *z)
{
    (void)o;
    (void)cat;
    (void)n;
    (void)x;
    (void)y;
    (void)z;
    abort();
}

int off_check(tpc_off_t *o, tpc_off_cat_t cat)
{
    (void)o;
    (void)cat;
    abort();
}

int off_equal(tpc_off_t *o, const uint8_t in[32], int *equal)
{
    (void)o;
    (void)in;
    (void)equal;
    abort();
}

int off_equal_with_abits(tpc_off_t *o, const uint8_t in[32],
                         const tpc_abits_t *pre_abits, int *equal)
{
    (void)o;
    (void)in;
    (void)pre_abits;
    (void)equal;
    abort();
}

int tpc_off_input(tpc_off_t *o, size_t n, const uint8_t *own_bits,
                  tpc_abits_t out[2])
{
    (void)o;
    (void)n;
    (void)own_bits;
    (void)out;
    abort();
}

void off_trim_heap(void)
{
}

void off_zeroize(void *ptr, size_t len)
{
    if (ptr != NULL && len > 0U) {
        memset(ptr, 0, len);
#if defined(__GNUC__) || defined(__clang__)
        __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
    }
}

void *off_large_alloc(size_t bytes)
{
    return calloc(bytes > 0U ? bytes : 1U, 1U);
}

void off_large_free(void *ptr, size_t bytes)
{
    if (ptr != NULL) {
        off_zeroize(ptr, bytes > 0U ? bytes : 1U);
        free(ptr);
    }
}
