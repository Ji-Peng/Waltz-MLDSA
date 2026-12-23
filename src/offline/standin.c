/*
 * TEST STAND-IN for the Boolean preprocessing circuit (see standin.h).
 */

#include "standin.h"

#include <stdlib.h>
#include <string.h>

#include "internal.h"

/*
 * Authenticated sharing of the bit v under the global keys: P_0 holds
 * (x_0, M_0, K_0), P_1 holds (x_1, M_1, K_1) with x_0 xor x_1 = v,
 * M_0 = K_1 xor x_0 Delta_1, M_1 = K_0 xor x_1 Delta_0.
 */
#define SHARE_RND 33U

static void share_bit(const uint8_t *rnd, const tpc_block128_t delta[2],
                      unsigned int v, tpc_abits_t *w0, tpc_abits_t *w1,
                      size_t i)
{
    tpc_gf_t k0;
    tpc_gf_t k1;
    tpc_gf_t d0;
    tpc_gf_t d1;
    uint8_t x0;
    uint8_t x1;
    x0 = (uint8_t)(rnd[32] & 1U);
    x1 = (uint8_t)(x0 ^ (v & 1U));
    k0.lo = tpc_block128_load_le(rnd).lo;
    k0.hi = tpc_block128_load_le(rnd).hi;
    k1.lo = tpc_block128_load_le(rnd + 16).lo;
    k1.hi = tpc_block128_load_le(rnd + 16).hi;
    d0.lo = delta[0].lo;
    d0.hi = delta[0].hi;
    d1.lo = delta[1].lo;
    d1.hi = delta[1].hi;
    w0->bit[i] = x0;
    gf_store(&w0->key[i], k0);
    gf_store(&w0->mac[i], tpc_gf_xor(k1, tpc_gf_sel(x0, d1)));
    w1->bit[i] = x1;
    gf_store(&w1->key[i], k1);
    gf_store(&w1->mac[i], tpc_gf_xor(k0, tpc_gf_sel(x1, d0)));
}

int tpc_standin_attempt(tpc_dealer_t *d, const tpc_params_t *p,
                        const tpc_block128_t delta[2],
                        tpc_off_attempt_in_t in[2], int32_t *nonce_out,
                        const tpc_dealer_opts_t *opts)
{
    const size_t lN = p->l * TPC_N;
    const size_t kN = p->k * TPC_N;
    const size_t G = p->gates;
    const size_t nw = p->w1_bits * kN;
    const unsigned int n = p->n;
    const uint16_t nmask = (uint16_t)((1U << n) - 1U);
    tpc_dealer_values_t v;
    tpc_abits_t w1w[2];
    uint8_t *rnd = NULL;
    const uint8_t *rp;
    size_t i;
    size_t j;
    int b;
    int rc;

    memset(in, 0, 2U * sizeof(*in));
    memset(w1w, 0, sizeof(w1w));
    rc = tpc_dealer_values(d, &v, opts);
    if (rc != 0) {
        return rc;
    }
    rc = -1;
    rnd = (uint8_t *)malloc((nw + G * n) * SHARE_RND);
    if (rnd == NULL) {
        goto done;
    }
    tpc_dealer_random(d, rnd, (nw + G * n) * SHARE_RND);
    rp = rnd;
    for (b = 0; b < 2; b++) {
        in[b].y = (int32_t *)malloc(lN * sizeof(int32_t));
        in[b].w1_bits = (uint8_t *)calloc(TPC_BITVEC_BYTES(nw), 1U);
        in[b].w1_mac =
            (tpc_block128_t *)malloc(nw * sizeof(tpc_block128_t));
        in[b].w1_key =
            (tpc_block128_t *)malloc(nw * sizeof(tpc_block128_t));
        in[b].r = (uint16_t *)malloc(G * sizeof(uint16_t));
        if (in[b].y == NULL || in[b].w1_bits == NULL ||
            in[b].w1_mac == NULL || in[b].w1_key == NULL ||
            in[b].r == NULL || tpc_abits_alloc(&w1w[b], nw) != 0 ||
            tpc_abits_alloc(&in[b].alpha, G * (n - 1U)) != 0 ||
            tpc_abits_alloc(&in[b].kbit, G) != 0) {
            goto done;
        }
    }
    memcpy(in[0].y, v.y0, lN * sizeof(int32_t));
    memcpy(in[1].y, v.y1, lN * sizeof(int32_t));
    if (nonce_out != NULL) {
        memcpy(nonce_out, v.nonce, lN * sizeof(int32_t));
    }
    /* w1 wires */
    for (i = 0U; i < kN; i++) {
        unsigned int bb;
        for (bb = 0U; bb < p->w1_bits; bb++) {
            share_bit(rp, delta, ((uint32_t)v.w1[i] >> bb) & 1U, &w1w[0],
                      &w1w[1], i * p->w1_bits + bb);
            rp += SHARE_RND;
        }
    }
    for (b = 0; b < 2; b++) {
        for (i = 0U; i < nw; i++) {
            in[b].w1_bits[i >> 3] = (uint8_t)(in[b].w1_bits[i >> 3] |
                                              (w1w[b].bit[i] << (i & 7U)));
            in[b].w1_mac[i] = tpc_block128_from_u64(w1w[b].mac[i].w[0],
                                                    w1w[b].mac[i].w[1]);
            in[b].w1_key[i] = tpc_block128_from_u64(w1w[b].key[i].w[0],
                                                    w1w[b].key[i].w[1]);
        }
    }
    /* mask shares (each party's own uniform input) and gate wires */
    tpc_dealer_random(d, in[0].r, G * sizeof(uint16_t));
    tpc_dealer_random(d, in[1].r, G * sizeof(uint16_t));
    for (j = 0U; j < G; j++) {
        uint32_t alpha;
        unsigned int bb;
        in[0].r[j] = (uint16_t)(in[0].r[j] & nmask);
        in[1].r[j] = (uint16_t)(in[1].r[j] & nmask);
        alpha = ((uint32_t)in[0].r[j] + in[1].r[j] + v.thr[j]) & nmask;
        for (bb = 0U; bb + 1U < n; bb++) {
            share_bit(rp, delta, (alpha >> bb) & 1U, &in[0].alpha,
                      &in[1].alpha, j * (n - 1U) + bb);
            rp += SHARE_RND;
        }
        share_bit(rp, delta, ((alpha >> (n - 1U)) & 1U) ^ v.dir[j],
                  &in[0].kbit, &in[1].kbit, j);
        rp += SHARE_RND;
    }
    rc = 0;
done:
    if (rnd != NULL) {
        memset(rnd, 0, (nw + G * n) * SHARE_RND);
        free(rnd);
    }
    tpc_abits_release(&w1w[0]);
    tpc_abits_release(&w1w[1]);
    tpc_dealer_values_free(&v);
    if (rc != 0) {
        tpc_off_attempt_in_release(p, &in[0]);
        tpc_off_attempt_in_release(p, &in[1]);
    }
    return rc;
}
