/*
 * Preparation of attempt groups and of the key-share commitments.
 *
 * Order of a group of A attempts (the circuit outputs are given; a group
 * that was not charged to the lifetime limit of the pairing when its
 * circuits were evaluated is charged first):
 *   1. commitments to all mask shares of the group;
 *   2. one consistency run (both provers) on the mask shares;
 *   3. the table gates of all A G gates in one batch;
 *   4. only when every check has passed, each attempt is recorded as
 *      prepared with its material.
 */

#include <stdlib.h>
#include <string.h>

#include "internal.h"

static size_t mac_elems(size_t m)
{
    return TPC_MAC_REPS * m * TPC_GR_DEG;
}

void tpc_off_attempt_in_release(const tpc_params_t *p,
                                tpc_off_attempt_in_t *in)
{
    size_t nw = p->w1_bits * p->k * TPC_N;
    if (in == NULL) {
        return;
    }
    if (in->y != NULL) {
        memset(in->y, 0, p->l * TPC_N * sizeof(int32_t));
    }
    if (in->w1_mac != NULL) {
        memset(in->w1_mac, 0, nw * sizeof(tpc_block128_t));
    }
    if (in->w1_key != NULL) {
        memset(in->w1_key, 0, nw * sizeof(tpc_block128_t));
    }
    if (in->r != NULL) {
        memset(in->r, 0, p->gates * sizeof(uint16_t));
    }
    free(in->y);
    free(in->w1_bits);
    free(in->w1_mac);
    free(in->w1_key);
    free(in->r);
    tpc_abits_release(&in->alpha);
    tpc_abits_release(&in->kbit);
    tpc_abits_release(&in->mask[0]);
    tpc_abits_release(&in->mask[1]);
    memset(in, 0, sizeof(*in));
}

/* Concatenate the wires src[0 .. A) into dst. */
static int concat(tpc_abits_t *dst, size_t A,
                  const tpc_abits_t *const *src)
{
    size_t total = 0U;
    size_t a;
    size_t pos = 0U;
    for (a = 0U; a < A; a++) {
        total += src[a]->n;
    }
    if (tpc_abits_alloc(dst, total) != 0) {
        return -1;
    }
    for (a = 0U; a < A; a++) {
        size_t c = src[a]->n;
        memcpy(dst->bit + pos, src[a]->bit, c);
        memcpy(dst->mac + pos, src[a]->mac, c * sizeof(tpc_gf128_t));
        memcpy(dst->key + pos, src[a]->key, c * sizeof(tpc_gf128_t));
        pos += c;
    }
    return 0;
}

int tpc_off_commit_key(tpc_off_t *o, tpc_party_t *P, const uint16_t *sn)
{
    const tpc_params_t *p;
    size_t G;
    unsigned int n;
    uint8_t *bits = NULL;
    tpc_abits_t w[2];
    size_t j;
    unsigned int b;
    int rc = -1;
    memset(w, 0, sizeof(w));
    if (o == NULL || P == NULL || sn == NULL || o->dead || P->dead ||
        P->p != o->p || P->id != o->id) {
        return -1;
    }
    p = o->p;
    G = p->gates;
    n = p->n;
    bits = (uint8_t *)malloc(G * n);
    if (bits == NULL) {
        goto done;
    }
    off_meter_begin(o, TPC_OFF_KEY);
    for (j = 0U; j < G; j++) {
        for (b = 0U; b < n; b++) {
            bits[j * n + b] = (uint8_t)((sn[j] >> b) & 1U);
        }
    }
    if (tpc_off_input(o, G * n, bits, w) != 0 ||
        off_gr_commit(o, G, sn, P->sn_mac, P->sn_key) != 0) {
        goto done;
    }
    off_meter_end(o);
    if (off_link(o, G, sn, P->sn_mac, P->sn_key, w) != 0) {
        goto done;
    }
    memcpy(P->sn, sn, G * sizeof(uint16_t));
    if (tpc_off_bind_party(o, P) != 0) {
        goto done;
    }
    P->has_key = 1;
    rc = 0;
done:
    if (rc != 0) {
        off_fail(o);
        tpc_party_retire(P);
    }
    tpc_abits_release(&w[0]);
    tpc_abits_release(&w[1]);
    if (bits != NULL) {
        memset(bits, 0, G * n);
        free(bits);
    }
    return rc;
}

int tpc_off_prepare(tpc_off_t *o, tpc_party_t *P, size_t A,
                    tpc_off_attempt_in_t *in, uint32_t *atts)
{
    const tpc_params_t *p;
    size_t G;
    size_t g;
    size_t D;
    uint16_t *r = NULL;
    uint16_t *mac = NULL;
    uint16_t *key = NULL;
    tpc_abits_t bits[2];
    tpc_abits_t alpha;
    tpc_abits_t kbit;
    const tpc_abits_t **src = NULL;
    tpc_attempt_data_t **ad = NULL;
    size_t a;
    size_t t;
    int rc = -1;

    memset(bits, 0, sizeof(bits));
    memset(&alpha, 0, sizeof(alpha));
    memset(&kbit, 0, sizeof(kbit));
    if (o == NULL || P == NULL) {
        return -1;
    }
    p = o->p;
    G = p->gates;
    g = A * G;
    D = p->D;
    (void)D;
    if (o->dead || P->dead || !P->has_key || A == 0U || in == NULL ||
        atts == NULL || P->p != p || P->id != o->id) {
        goto done;
    }
    /* A group whose circuits tpc_off_eval_group evaluated is already
     * charged to the lifetime limit; otherwise the group starts here. */
    if (o->grp_open > 0U) {
        o->grp_open--;
    } else if (off_group_begin(o, P) != 0) {
        goto done;
    }
    r = (uint16_t *)malloc(g * sizeof(uint16_t));
    mac = (uint16_t *)malloc(mac_elems(g) * sizeof(uint16_t));
    key = (uint16_t *)malloc(mac_elems(g) * sizeof(uint16_t));
    src = (const tpc_abits_t **)malloc(A * sizeof(*src));
    ad = (tpc_attempt_data_t **)calloc(A, sizeof(*ad));
    if (r == NULL || mac == NULL || key == NULL || src == NULL ||
        ad == NULL) {
        goto done;
    }
    for (a = 0U; a < A; a++) {
        memcpy(r + a * G, in[a].r, G * sizeof(uint16_t));
    }

    /* 1. commitments to the mask shares */
    off_meter_begin(o, TPC_OFF_COMMIT);
    if (off_gr_commit(o, g, r, mac, key) != 0) {
        goto done;
    }
    off_meter_end(o);

    /* 2. consistency of commitments and mask bits */
    for (t = 0U; t < 2U; t++) {
        for (a = 0U; a < A; a++) {
            src[a] = &in[a].mask[t];
        }
        if (concat(&bits[t], A, src) != 0) {
            goto done;
        }
        for (a = 0U; a < A; a++) {
            tpc_abits_release(&in[a].mask[t]);
        }
    }
    if (off_link(o, g, r, mac, key, bits) != 0) {
        goto done;
    }
    tpc_abits_release(&bits[0]);
    tpc_abits_release(&bits[1]);
    free(r);
    r = NULL;

    /* 3. table gates of the group */
    for (a = 0U; a < A; a++) {
        src[a] = &in[a].alpha;
    }
    if (concat(&alpha, A, src) != 0) {
        goto done;
    }
    for (a = 0U; a < A; a++) {
        tpc_abits_release(&in[a].alpha);
    }
    for (a = 0U; a < A; a++) {
        src[a] = &in[a].kbit;
    }
    if (concat(&kbit, A, src) != 0) {
        goto done;
    }
    for (a = 0U; a < A; a++) {
        tpc_abits_release(&in[a].kbit);
    }
    if (off_tables(o, g, &alpha, &kbit, NULL, ad, A) != 0) {
        goto done;
    }

    /* 4. record the attempts */
    for (a = 0U; a < A; a++) {
        tpc_attempt_data_t *d = ad[a];
        size_t nw = p->w1_bits * p->k * TPC_N;
        if (d == NULL) {
            goto done;
        }
        memcpy(d->y, in[a].y, p->l * TPC_N * sizeof(int32_t));
        memcpy(d->w1_bits, in[a].w1_bits, TPC_BITVEC_BYTES(nw));
        memcpy(d->w1_mac, in[a].w1_mac, nw * sizeof(tpc_block128_t));
        memcpy(d->w1_key, in[a].w1_key, nw * sizeof(tpc_block128_t));
        memcpy(d->r, in[a].r, G * sizeof(uint16_t));
        for (t = 0U; t < TPC_MAC_REPS; t++) {
            memcpy(d->r_mac + t * G * TPC_GR_DEG,
                   mac + (t * g + a * G) * TPC_GR_DEG,
                   G * TPC_GR_DEG * sizeof(uint16_t));
            memcpy(d->r_key + t * G * TPC_GR_DEG,
                   key + (t * g + a * G) * TPC_GR_DEG,
                   G * TPC_GR_DEG * sizeof(uint16_t));
        }
    }
    for (a = 0U; a < A; a++) {
        uint32_t att = o->next_att++;
        if (tpc_party_add_attempt(P, att, ad[a]) != 0) {
            ad[a] = NULL;
            goto done;
        }
        ad[a] = NULL;
        atts[a] = att;
    }
    rc = 0;
done:
    if (rc != 0) {
        off_fail(o);
        tpc_party_retire(P);
    }
    if (ad != NULL) {
        for (a = 0U; a < A; a++) {
            tpc_attempt_free(p, ad[a]);
        }
    }
    if (in != NULL) {
        for (a = 0U; a < A; a++) {
            tpc_off_attempt_in_release(p, &in[a]);
        }
    }
    tpc_abits_release(&bits[0]);
    tpc_abits_release(&bits[1]);
    tpc_abits_release(&alpha);
    tpc_abits_release(&kbit);
    free(r);
    free(mac);
    free(key);
    free(src);
    free(ad);
    off_trim_heap();
    return rc;
}

int tpc_off_input_masks(tpc_off_t *o, size_t A, tpc_off_attempt_in_t *in)
{
    const tpc_params_t *p = o->p;
    const size_t G = p->gates;
    const unsigned int n = p->n;
    uint8_t *bits = (uint8_t *)malloc(A * G * n);
    tpc_abits_t w[2];
    size_t a;
    size_t j;
    unsigned int b;
    unsigned int i;
    int rc = -1;
    memset(w, 0, sizeof(w));
    if (bits == NULL || o->dead) {
        free(bits);
        return off_fail(o);
    }
    off_meter_begin(o, TPC_OFF_MASK_INPUT);
    for (a = 0U; a < A; a++) {
        for (j = 0U; j < G; j++) {
            for (b = 0U; b < n; b++) {
                bits[(a * G + j) * n + b] =
                    (uint8_t)((in[a].r[j] >> b) & 1U);
            }
        }
    }
    if (tpc_off_input(o, A * G * n, bits, w) != 0) {
        goto done;
    }
    for (a = 0U; a < A; a++) {
        for (i = 0U; i < 2U; i++) {
            size_t c = G * n;
            tpc_abits_release(&in[a].mask[i]);
            if (tpc_abits_alloc(&in[a].mask[i], c) != 0) {
                goto done;
            }
            memcpy(in[a].mask[i].bit, w[i].bit + a * c, c);
            memcpy(in[a].mask[i].mac, w[i].mac + a * c,
                   c * sizeof(tpc_gf128_t));
            memcpy(in[a].mask[i].key, w[i].key + a * c,
                   c * sizeof(tpc_gf128_t));
        }
    }
    rc = 0;
done:
    off_meter_end(o);
    tpc_abits_release(&w[0]);
    tpc_abits_release(&w[1]);
    memset(bits, 0, A * G * n);
    free(bits);
    if (rc != 0) {
        return off_fail(o);
    }
    return 0;
}
