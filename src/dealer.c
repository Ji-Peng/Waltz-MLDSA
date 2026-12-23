/*
 * TRUSTED DEALER: test and benchmark stand-in for the preprocessing
 * protocol (see dealer.h). Not a secure preprocessing protocol.
 */

#include "dealer.h"

#include <stdlib.h>
#include <string.h>

#include "fips204.h"
#include "oracle.h"
#include "prg.h"

#define Z23_MASK 0x7FFFFFU

struct tpc_dealer {
    const tpc_params_t *p;
    tpc_prg_t prg;
    tpc_block128_t delta[2];
    /* lambda[i] is held by P_i */
    uint8_t lambda[2][TPC_MAC_REPS];
    tpc_poly_t a_ntt[TPC_MAX_K * TPC_MAX_L];
    uint32_t next_att;
    int has_key;
};

/*
 * ------------------------------------------------------------ helpers --
 */

static void bulk_random(tpc_dealer_t *d, void *out, size_t len)
{
    uint8_t seed[TPC_PRG_SEED_BYTES];
    tpc_prg_bytes(&d->prg, seed, sizeof(seed));
    tpc_prg_expand((uint8_t *)out, len, seed);
}

static tpc_block128_t rand_block(tpc_dealer_t *d)
{
    uint64_t lo = tpc_prg_u64(&d->prg);
    uint64_t hi = tpc_prg_u64(&d->prg);
    return tpc_block128_from_u64(lo, hi);
}

/* Exact range flag of a 23-bit value: [x >= q]. */
static int flag_q(uint32_t x)
{
    return ((x >> 13) & 0x3FFU) == 0x3FFU && (x & 0x1FFFU) != 0U;
}

/*
 * 23-bit modular subtraction of the circuit: x - x' mod q for x, x' < q.
 */
static uint32_t subq23(uint32_t x, uint32_t xp)
{
    uint32_t dd = (x - xp) & Z23_MASK;
    uint32_t bo = (x < xp) ? 1U : 0U;
    return (dd + bo * TPC_Q_U32) & Z23_MASK;
}

/* (thr, dir)(u, gamma): thr in [0, 2 beta + 1]. */
static void thr_dir(int32_t u, int32_t gamma, int32_t beta, uint32_t *thr,
                    uint32_t *dir)
{
    if (u >= 2 * gamma - 2 * beta) {
        *thr = (uint32_t)(2 * gamma - u);
        *dir = 0U;
    } else if (u <= 2 * beta) {
        *thr = (uint32_t)(2 * beta + 1 - u);
        *dir = 1U;
    } else {
        *thr = 0U;
        *dir = 1U;
    }
}

/*
 * Commit `cnt` values x (modulo 2^n) of a prover under the verifier's keys
 * lam: prover MACs M_t uniform in GR(2^n, 8), verifier keys
 * K_t = M_t + x Lambda_t. Layout [rep][value][TPC_GR_DEG].
 */
static void commit(tpc_dealer_t *d, uint16_t *mac, uint16_t *key,
                   const uint16_t *x, size_t cnt, const uint8_t *lam)
{
    const tpc_params_t *p = d->p;
    size_t ne = TPC_MAC_REPS * cnt * TPC_GR_DEG;
    uint16_t m = (uint16_t)((1U << p->n) - 1U);
    size_t t;
    size_t j;
    unsigned int e;
    bulk_random(d, mac, ne * sizeof(uint16_t));
    for (t = 0U; t < TPC_MAC_REPS; t++) {
        for (j = 0U; j < cnt; j++) {
            size_t o = (t * cnt + j) * TPC_GR_DEG;
            for (e = 0U; e < TPC_GR_DEG; e++) {
                uint16_t sel =
                    (uint16_t)(0U - (((unsigned int)lam[t] >> e) & 1U));
                mac[o + e] = (uint16_t)(mac[o + e] & m);
                key[o + e] = (uint16_t)((mac[o + e] + (x[j] & sel)) & m);
            }
        }
    }
}

/*
 * ----------------------------------------------------------- lifecycle --
 */

tpc_dealer_t *tpc_dealer_new(const tpc_params_t *p, const uint8_t seed[32])
{
    tpc_dealer_t *d;
    if (p == NULL) {
        return NULL;
    }
    d = (tpc_dealer_t *)calloc(1U, sizeof(*d));
    if (d == NULL) {
        return NULL;
    }
    d->p = p;
    tpc_prg_init(&d->prg, seed, 0x6465616c6572ULL);
    return d;
}

void tpc_dealer_free(tpc_dealer_t *d)
{
    if (d != NULL) {
        tpc_prg_release(&d->prg);
        memset(d, 0, sizeof(*d));
        free(d);
    }
}

/*
 * FIPS 204 key from key_seed; public values and the shares of s1 modulo q
 * into both parties; the shares of (s1 || s2) modulo 2^n into sn[0..1].
 */
static int keygen_shares(tpc_dealer_t *d, tpc_party_t *P[2],
                         const uint8_t key_seed[32], uint8_t *sk_out,
                         uint16_t *sn[2])
{
    const tpc_params_t *p = d->p;
    uint8_t pk[TPC_MAX_PK_BYTES];
    uint8_t sk[TPC_MAX_SK_BYTES];
    uint8_t rho[32];
    uint8_t rho_pk[32];
    uint8_t tr[TPC_TR_BYTES];
    int32_t s[(TPC_MAX_L + TPC_MAX_K) * TPC_N];
    int32_t t0[TPC_MAX_K * TPC_N];
    int32_t t1[TPC_MAX_K * TPC_N];
    int32_t as1[TPC_MAX_K * TPC_N];
    size_t lN = p->l * TPC_N;
    size_t kN = p->k * TPC_N;
    size_t G = p->gates;
    uint16_t nmask = (uint16_t)((1U << p->n) - 1U);
    size_t i;
    int b;

    if (P[0] == NULL || P[1] == NULL || P[0]->dead || P[1]->dead ||
        P[0]->p != p || P[1]->p != p || P[0]->id != 0U || P[1]->id != 1U) {
        return -1;
    }
    if (tpc_fips_keypair(p, pk, sk, key_seed) != 0) {
        return -1;
    }
    tpc_fips_sk_decode(rho, tr, s, s + lN, t0, sk, p);
    tpc_fips_pk_decode(rho_pk, t1, pk, p);
    if (memcmp(rho, rho_pk, 32U) != 0) {
        return -1;
    }
    tpc_fips_expand_a(d->a_ntt, rho, p);
    /* Consistency: A s1 + s2 = t1 2^d + t0. */
    tpc_fips_matvec(as1, d->a_ntt, s, p);
    for (i = 0U; i < kN; i++) {
        int32_t tv =
            tpc_mod_q((int64_t)t1[i] * (1 << TPC_MLDSA_D) + t0[i]);
        if (tpc_mod_q((int64_t)as1[i] + s[lN + i]) != tv) {
            return -1;
        }
        as1[i] = tv;
    }
    for (b = 0; b < 2; b++) {
        tpc_party_t *Q = P[b];
        memcpy(Q->pk, pk, p->pk_bytes);
        memcpy(Q->tr, tr, TPC_TR_BYTES);
        memcpy(Q->t, as1, kN * sizeof(int32_t));
        memcpy(Q->t0, t0, kN * sizeof(int32_t));
        memcpy(Q->a_ntt, d->a_ntt, p->k * p->l * sizeof(tpc_poly_t));
    }
    /* Shares of s1 modulo q: P_1 uniform, P_0 the difference. */
    for (i = 0U; i < lN; i++) {
        int32_t r = tpc_prg_mod_q(&d->prg);
        P[1]->s1q[i] = r;
        P[0]->s1q[i] = tpc_mod_q((int64_t)s[i] - r);
    }
    /* Shares of (s1 || s2) modulo 2^n. */
    for (i = 0U; i < G; i++) {
        uint16_t r = (uint16_t)(tpc_prg_u32(&d->prg) & nmask);
        sn[1][i] = r;
        sn[0][i] = (uint16_t)(((uint16_t)s[i] - r) & nmask);
    }
    if (sk_out != NULL) {
        memcpy(sk_out, sk, p->sk_bytes);
    }
    memset(sk, 0, sizeof(sk));
    memset(s, 0, sizeof(s));
    d->has_key = 1;
    return 0;
}

int tpc_dealer_keygen(tpc_dealer_t *d, tpc_party_t *p0, tpc_party_t *p1,
                      const uint8_t key_seed[32], uint8_t *sk_out)
{
    const tpc_params_t *p = d->p;
    tpc_party_t *P[2];
    uint8_t nonce[2][32];
    uint8_t pid[32];
    uint16_t sn[2][(TPC_MAX_L + TPC_MAX_K) * TPC_N];
    uint16_t *snp[2];
    size_t G = p->gates;
    int b;
    static const uint8_t id0[] = {'p', 'a', 'r', 't', 'y', '0'};
    static const uint8_t id1[] = {'p', 'a', 'r', 't', 'y', '1'};

    P[0] = p0;
    P[1] = p1;
    snp[0] = sn[0];
    snp[1] = sn[1];
    if (p0 == NULL || p1 == NULL || p0->dead || p1->dead || p0->p != p ||
        p1->p != p || p0->id != 0U || p1->id != 1U) {
        return -1;
    }

    /* Pairing: pid, Delta_0, Delta_1, Lambda of each verifier. */
    tpc_prg_bytes(&d->prg, nonce[0], 32U);
    tpc_prg_bytes(&d->prg, nonce[1], 32U);
    tpc_oracle_sid(pid, id0, sizeof(id0), id1, sizeof(id1), nonce[0],
                   nonce[1]);
    for (b = 0; b < 2; b++) {
        d->delta[b] = rand_block(d);
        tpc_prg_bytes(&d->prg, d->lambda[b], TPC_MAC_REPS);
    }
    if (keygen_shares(d, P, key_seed, sk_out, snp) != 0) {
        return -1;
    }
    for (b = 0; b < 2; b++) {
        tpc_party_t *Q = P[b];
        memcpy(Q->pid, pid, 32U);
        Q->delta = d->delta[b];
        memcpy(Q->lambda, d->lambda[b], TPC_MAC_REPS);
    }
    /* Commitments to the shares modulo 2^n. */
    for (b = 0; b < 2; b++) {
        memcpy(P[b]->sn, sn[b], G * sizeof(uint16_t));
        commit(d, P[b]->sn_mac, P[1 - b]->sn_key, sn[b], G,
               d->lambda[1 - b]);
        P[b]->has_key = 1;
    }
    memset(sn, 0, sizeof(sn));
    return 0;
}

int tpc_dealer_key_shares(tpc_dealer_t *d, tpc_party_t *p0,
                          tpc_party_t *p1, const uint8_t key_seed[32],
                          uint8_t *sk_out, uint16_t *sn0, uint16_t *sn1)
{
    tpc_party_t *P[2];
    uint16_t *sn[2];
    P[0] = p0;
    P[1] = p1;
    sn[0] = sn0;
    sn[1] = sn1;
    return keygen_shares(d, P, key_seed, sk_out, sn);
}

/*
 * -------------------------------------------------------- preparation --
 */

void tpc_dealer_values_free(tpc_dealer_values_t *v)
{
    if (v == NULL) {
        return;
    }
    free(v->y0);
    free(v->y1);
    free(v->w1);
    free(v->thr);
    free(v->dir);
    free(v->nonce);
    memset(v, 0, sizeof(*v));
}

int tpc_dealer_values(tpc_dealer_t *d, tpc_dealer_values_t *v,
                      const tpc_dealer_opts_t *opts)
{
    const tpc_params_t *p = d->p;
    size_t lN = p->l * TPC_N;
    size_t kN = p->k * TPC_N;
    size_t G = p->gates;
    uint32_t amask = (1U << p->z_bits) - 1U;
    uint32_t *ubar = NULL;
    uint32_t *R = NULL;
    int32_t *wv0 = NULL;
    int32_t *nv1 = NULL;
    int32_t *w0 = NULL;
    int rc = -1;
    size_t i;
    size_t j;

    memset(v, 0, sizeof(*v));
    if (!d->has_key) {
        return -1;
    }
    v->y0 = (int32_t *)malloc(lN * sizeof(int32_t));
    v->y1 = (int32_t *)malloc(lN * sizeof(int32_t));
    v->w1 = (int32_t *)malloc(kN * sizeof(int32_t));
    v->thr = (uint32_t *)malloc(G * sizeof(uint32_t));
    v->dir = (uint32_t *)malloc(G * sizeof(uint32_t));
    v->nonce = (int32_t *)malloc(lN * sizeof(int32_t));
    ubar = (uint32_t *)malloc(lN * sizeof(uint32_t));
    R = (uint32_t *)malloc(lN * sizeof(uint32_t));
    wv0 = (int32_t *)malloc(kN * sizeof(int32_t));
    nv1 = (int32_t *)malloc(kN * sizeof(int32_t));
    w0 = (int32_t *)malloc(kN * sizeof(int32_t));
    if (v->y0 == NULL || v->y1 == NULL || v->w1 == NULL ||
        v->thr == NULL || v->dir == NULL || v->nonce == NULL ||
        ubar == NULL || R == NULL || wv0 == NULL || nv1 == NULL ||
        w0 == NULL) {
        goto done;
    }

    /* Random nonce encoding ubar (a bits); y = ubar - (gamma1 - 1). */
    for (i = 0U; i < lN; i++) {
        ubar[i] = tpc_prg_u32(&d->prg) & amask;
    }
    /* Input of P_1: R uniform on [0, q) (rejection on 23-bit strings). */
    for (i = 0U; i < lN; i++) {
        R[i] = (uint32_t)tpc_prg_mod_q(&d->prg);
    }
    if (opts != NULL && opts->p1_nonce_input != NULL) {
        opts->p1_nonce_input(opts->ctx, R, lN);
        for (i = 0U; i < lN; i++) {
            R[i] &= Z23_MASK;
        }
    }
    /* Range flags of R: any flag 1 is fatal. */
    if (opts == NULL || !opts->skip_range_flags) {
        for (i = 0U; i < lN; i++) {
            if (flag_q(R[i])) {
                rc = -2;
                goto done;
            }
        }
    }
    /* Output to P_0: y0 = SUBQ(ubar, R); y^0 = y0 - (gamma1 - 1) mod q;
     * y^1 = R. */
    for (i = 0U; i < lN; i++) {
        uint32_t y0 = subq23(ubar[i], R[i]);
        v->y0[i] = tpc_mod_q((int64_t)y0 - (p->gamma1 - 1));
        v->y1[i] = (int32_t)R[i];
        v->nonce[i] = (int32_t)ubar[i] - (p->gamma1 - 1);
    }
    /*
     * Inputs w^0 = A y^0 (P_0) and n^1 = -A y^1 (P_1), with range flags.
     */
    tpc_fips_matvec(wv0, d->a_ntt, v->y0, p);
    tpc_fips_matvec(nv1, d->a_ntt, v->y1, p);
    for (i = 0U; i < kN; i++) {
        nv1[i] = tpc_mod_q(-(int64_t)nv1[i]);
    }
    if (opts == NULL || !opts->skip_range_flags) {
        for (i = 0U; i < kN; i++) {
            if (flag_q((uint32_t)wv0[i]) || flag_q((uint32_t)nv1[i])) {
                rc = -2;
                goto done;
            }
        }
    }
    /* w = SUBQ(w^0, n^1) = A y; (w1, w0) = Decompose(w). */
    for (i = 0U; i < kN; i++) {
        int32_t w = (int32_t)subq23((uint32_t)wv0[i], (uint32_t)nv1[i]);
        tpc_fips_decompose(w, p->gamma2, &v->w1[i], &w0[i]);
    }
    /* Thresholds and directions of the gates. */
    for (j = 0U; j < G; j++) {
        int32_t u;
        int32_t gamma;
        if (j < lN) {
            /* gamma1 - y */
            u = (int32_t)(amask - ubar[j]);
            gamma = p->gamma1;
        } else {
            u = p->gamma2 - w0[j - lN];
            gamma = p->gamma2;
        }
        thr_dir(u, gamma, p->beta, &v->thr[j], &v->dir[j]);
    }
    rc = 0;
done:
    free(ubar);
    free(R);
    free(wv0);
    free(nv1);
    free(w0);
    if (rc != 0) {
        tpc_dealer_values_free(v);
    }
    return rc;
}

int tpc_dealer_prepare(tpc_dealer_t *d, tpc_party_t *p0, tpc_party_t *p1,
                       uint32_t *att_out, const tpc_dealer_opts_t *opts)
{
    const tpc_params_t *p = d->p;
    size_t lN = p->l * TPC_N;
    size_t kN = p->k * TPC_N;
    size_t G = p->gates;
    size_t D = p->D;
    size_t nw = p->w1_bits * kN;
    uint16_t nmask = (uint16_t)((1U << p->n) - 1U);
    tpc_block128_t dstar = tpc_block128_xor(d->delta[0], d->delta[1]);
    tpc_attempt_data_t *a0 = NULL;
    tpc_attempt_data_t *a1 = NULL;
    tpc_dealer_values_t v;
    uint32_t att;
    int fail = 0;
    size_t i;
    size_t j;
    size_t x;

    memset(&v, 0, sizeof(v));
    if (!d->has_key || p0->dead || p1->dead) {
        return -1;
    }
    a0 = tpc_attempt_alloc(p);
    a1 = tpc_attempt_alloc(p);
    if (a0 == NULL || a1 == NULL || tpc_dealer_values(d, &v, opts) != 0) {
        fail = 1;
        goto done;
    }
    memcpy(a0->y, v.y0, lN * sizeof(int32_t));
    memcpy(a1->y, v.y1, lN * sizeof(int32_t));
    if (opts != NULL && opts->gate_nonce_out != NULL) {
        memcpy(opts->gate_nonce_out, v.nonce, lN * sizeof(int32_t));
    }

    /* Authenticated bits of w1: x = x^0 xor x^1,
     * M[x^i] = K_{1-i}[x^i] xor x^i Delta_{1-i}. */
    bulk_random(d, a0->w1_bits, nw / 8U);
    bulk_random(d, a0->w1_key, nw * sizeof(tpc_block128_t));
    bulk_random(d, a1->w1_key, nw * sizeof(tpc_block128_t));
    for (i = 0U; i < kN; i++) {
        unsigned int b;
        for (b = 0U; b < p->w1_bits; b++) {
            size_t wi = i * p->w1_bits + b;
            uint8_t xbit = (uint8_t)(((uint32_t)v.w1[i] >> b) & 1U);
            uint8_t x0 = (uint8_t)(((unsigned int)a0->w1_bits[wi >> 3] >>
                                    (wi & 7U)) &
                                   1U);
            uint8_t x1 = (uint8_t)(xbit ^ x0);
            a1->w1_bits[wi >> 3] =
                (uint8_t)(a1->w1_bits[wi >> 3] | (x1 << (wi & 7U)));
            a0->w1_mac[wi] =
                x0 ? tpc_block128_xor(a1->w1_key[wi], d->delta[1])
                   : a1->w1_key[wi];
            a1->w1_mac[wi] =
                x1 ? tpc_block128_xor(a0->w1_key[wi], d->delta[0])
                   : a0->w1_key[wi];
        }
    }

    /* Mask shares and their commitments (P_0 to P_1 and P_1 to P_0). */
    bulk_random(d, a0->r, G * sizeof(uint16_t));
    bulk_random(d, a1->r, G * sizeof(uint16_t));
    for (j = 0U; j < G; j++) {
        a0->r[j] = (uint16_t)(a0->r[j] & nmask);
        a1->r[j] = (uint16_t)(a1->r[j] & nmask);
    }
    commit(d, a0->r_mac, a1->r_key, a0->r, G, d->lambda[1]);
    commit(d, a1->r_mac, a0->r_key, a1->r, G, d->lambda[0]);

    /* Comparison tables: alpha = r^0 + r^1 + thr mod 2^n,
     * K = alpha[n-1] xor dir, F[x] = K xor [x < alpha mod D];
     * sigma^0[x] uniform, sigma^1[x] = sigma^0[x] xor F[x] Delta*. */
    bulk_random(d, a0->table, G * D * sizeof(tpc_block128_t));
    for (j = 0U; j < G; j++) {
        uint32_t alpha;
        uint32_t am;
        uint32_t kb;
        const tpc_block128_t *s0 = a0->table + j * D;
        tpc_block128_t *s1 = a1->table + j * D;
        alpha =
            ((uint32_t)a0->r[j] + (uint32_t)a1->r[j] + v.thr[j]) & nmask;
        kb = ((alpha >> (p->n - 1U)) & 1U) ^ v.dir[j];
        am = alpha & (p->D - 1U);
        for (x = 0U; x < D; x++) {
            uint64_t f = (uint64_t)(kb ^ ((x < am) ? 1U : 0U));
            uint64_t m = 0ULL - f;
            s1[x] = tpc_block128_from_u64(s0[x].lo ^ (dstar.lo & m),
                                          s0[x].hi ^ (dstar.hi & m));
        }
    }

    att = d->next_att++;
    if (tpc_party_add_attempt(p0, att, a0) != 0) {
        a0 = NULL;
        fail = 1;
        goto done;
    }
    a0 = NULL;
    if (tpc_party_add_attempt(p1, att, a1) != 0) {
        a1 = NULL;
        fail = 1;
        goto done;
    }
    a1 = NULL;
    if (att_out != NULL) {
        *att_out = att;
    }

done:
    tpc_attempt_free(p, a0);
    tpc_attempt_free(p, a1);
    tpc_dealer_values_free(&v);
    if (fail) {
        tpc_party_retire(p0);
        tpc_party_retire(p1);
        return -1;
    }
    return 0;
}

void tpc_dealer_random(tpc_dealer_t *d, void *out, size_t len)
{
    bulk_random(d, out, len);
}
