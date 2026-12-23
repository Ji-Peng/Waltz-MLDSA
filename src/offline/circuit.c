/*
 * Real two-party Boolean circuit evaluation for offline preprocessing.
 *
 * Per preparation group of A attempts:
 *   1. Ensure the triple pool holds enough AND triples for the whole
 *      group (z and w coefficient circuits, table one-hot vectors, and
 *      the 255-AND equality test), generating one bucketing batch.
 *   2. Sample uniform mask shares r^i_j in Z_{2^n} and (P1) uniform nonce
 *      shares R in [0, q). Evaluate z_coeff_nogate across all A l N
 *      coefficients, keeping flag(R), K and alpha_low authenticated and
 *      delivering y0 to P0 only.
 *   3. P0 computes y^0 = (y0 - (gamma1 - 1)) mod q (canonical) and
 *      w^0 = A y^0 mod q; P1 sets y^1 = R and n^1 = -A y^1 mod q.
 *   4. Evaluate w_coeff_nogate across all A k N coefficients, keeping
 *      flag(w^0), flag(n^1), w1, K and alpha_low authenticated.
 *   5. Open all range flags of the group (flag(R), flag(w^0), flag(n^1)
 *      for each attempt in order) in one checked opening under context
 *      (0x01, pid, grp, 0). Any nonzero flag or MAC mismatch is fatal.
 *   6. Assemble tpc_off_attempt_in_t[0..A) directly from the circuit
 *      outputs and the authenticated mask input wires.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fips204.h"
#include "internal.h"
#include "poly.h"

#define Z23_BITS 23U
#ifdef TPC_TESTING
#    define Z23_MASK 0x7FFFFFU
#    define BAD_RANGE_OFFSET 5000U
#endif

size_t tpc_off_default_group(const tpc_params_t *p)
{
    if (p == NULL) {
        return 0U;
    }
    if (p->level == TPC_LEVEL_44) {
        return 3U;
    }
    return 2U;
}

static int file_exists(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return 0;
    }
    fclose(fp);
    return 1;
}

int off_load_circuit_file(const tpc_off_t *o, const char *subdir,
                          const char *name, tpc_gmw_circuit_t *out)
{
    const char *env_dir = getenv("TPC_NETLIST_DIR");
    const char *dirs[5];
    size_t ndirs = 0U;
    size_t i;

    if (o != NULL && o->netlist_dir != NULL) {
        dirs[ndirs++] = o->netlist_dir;
    }
    if (env_dir != NULL && env_dir[0] != '\0') {
        dirs[ndirs++] = env_dir;
    }
    dirs[ndirs++] = "tools/circuit/netlists";
    dirs[ndirs++] = "../tools/circuit/netlists";
    dirs[ndirs++] = "../../tools/circuit/netlists";

    for (i = 0U; i < ndirs; i++) {
        char bp[512];
        char mp[512];
        int nb = snprintf(bp, sizeof(bp), "%s/%s/%s.bristol", dirs[i],
                          subdir, name);
        int nm = snprintf(mp, sizeof(mp), "%s/%s/%s.meta.json", dirs[i],
                          subdir, name);
        if (nb <= 0 || (size_t)nb >= sizeof(bp) || nm <= 0 ||
            (size_t)nm >= sizeof(mp)) {
            continue;
        }
        if (file_exists(bp) && file_exists(mp)) {
            return tpc_gmw_circuit_load(bp, mp, out);
        }
    }
    fprintf(stderr, "offline: netlist %s/%s not found; searched", subdir,
            name);
    for (i = 0U; i < ndirs; i++) {
        fprintf(stderr, " %s", dirs[i]);
    }
    fprintf(stderr, " (set TPC_NETLIST_DIR)\n");
    return -1;
}

static const char *level_subdir(tpc_level_t level)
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

static int ensure_prep_circuits(tpc_off_t *o)
{
    const tpc_params_t *p = o->p;
    const char *sub = level_subdir(p->level);
    tpc_gmw_circuit_t zc;
    tpc_gmw_circuit_t wc;

    if (o->circ_loaded) {
        return 0;
    }
    if (sub == NULL) {
        return -1;
    }
    memset(&zc, 0, sizeof(zc));
    memset(&wc, 0, sizeof(wc));
    if (off_load_circuit_file(o, sub, "z_coeff_nogate", &zc) != 0 ||
        off_load_circuit_file(o, sub, "w_coeff_nogate", &wc) != 0) {
        tpc_gmw_circuit_free(&zc);
        tpc_gmw_circuit_free(&wc);
        return -1;
    }

    /* Validate expected port structure against the parameter set. */
    if (zc.num_in_ports != 4U || zc.num_out_ports != 4U ||
        zc.in_ports[0].width != p->z_bits ||
        zc.in_ports[0].role != (int)TPC_GMW_IN_JOINT_RANDOM ||
        zc.in_ports[1].width != Z23_BITS ||
        zc.in_ports[1].role != (int)TPC_GMW_IN_P1 ||
        zc.in_ports[2].width != p->n ||
        zc.in_ports[2].role != (int)TPC_GMW_IN_P0 ||
        zc.in_ports[3].width != p->n ||
        zc.in_ports[3].role != (int)TPC_GMW_IN_P1 ||
        zc.out_ports[0].width != 1U || zc.out_ports[1].width != Z23_BITS ||
        zc.out_ports[1].role != (int)TPC_GMW_OUT_P0 ||
        zc.out_ports[2].width != 1U ||
        zc.out_ports[2].role != (int)TPC_GMW_OUT_SECRET ||
        zc.out_ports[3].width != p->n - 1U ||
        zc.out_ports[3].role != (int)TPC_GMW_OUT_SECRET) {
        tpc_gmw_circuit_free(&zc);
        tpc_gmw_circuit_free(&wc);
        return -1;
    }
    if (wc.num_in_ports != 4U || wc.num_out_ports != 5U ||
        wc.in_ports[0].width != Z23_BITS ||
        wc.in_ports[0].role != (int)TPC_GMW_IN_P0 ||
        wc.in_ports[1].width != Z23_BITS ||
        wc.in_ports[1].role != (int)TPC_GMW_IN_P1 ||
        wc.in_ports[2].width != p->n ||
        wc.in_ports[2].role != (int)TPC_GMW_IN_P0 ||
        wc.in_ports[3].width != p->n ||
        wc.in_ports[3].role != (int)TPC_GMW_IN_P1 ||
        wc.out_ports[0].width != 1U || wc.out_ports[1].width != 1U ||
        wc.out_ports[2].width != p->w1_bits ||
        wc.out_ports[2].role != (int)TPC_GMW_OUT_SECRET ||
        wc.out_ports[3].width != 1U ||
        wc.out_ports[3].role != (int)TPC_GMW_OUT_SECRET ||
        wc.out_ports[4].width != p->n - 1U ||
        wc.out_ports[4].role != (int)TPC_GMW_OUT_SECRET) {
        tpc_gmw_circuit_free(&zc);
        tpc_gmw_circuit_free(&wc);
        return -1;
    }

    /*
     * Keep all range flags authenticated inside GMW so the whole group's
     * flags are opened together in one checked opening.
     */
    if (tpc_gmw_circuit_set_output_receiver(&zc, 0U, TPC_GMW_OUT_SECRET) !=
            0 ||
        tpc_gmw_circuit_set_output_receiver(&wc, 0U, TPC_GMW_OUT_SECRET) !=
            0 ||
        tpc_gmw_circuit_set_output_receiver(&wc, 1U, TPC_GMW_OUT_SECRET) !=
            0) {
        tpc_gmw_circuit_free(&zc);
        tpc_gmw_circuit_free(&wc);
        return -1;
    }

    o->z_circ = zc;
    o->w_circ = wc;
    o->circ_loaded = 1;
    return 0;
}

static size_t onehot_ands_per_gate(const tpc_params_t *p)
{
    return (p->table_lo == 16U) ? 22U : 37U;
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

int tpc_off_eval_group(tpc_off_t *o, tpc_party_t *P, size_t A,
                       tpc_off_attempt_in_t *in)
{
    const tpc_params_t *p;
    size_t lN;
    size_t kN;
    size_t G;
    unsigned int n;
    unsigned int wb;
    uint16_t nmask;
    size_t nz;
    size_t nw_inst;
    size_t nw1;
    size_t nflags;
    size_t z_sec_stride;
    size_t w_sec_stride;
    size_t z_tr;
    size_t w_tr;
    size_t oh_tr;
    size_t group_tr;
    tpc_gmw_t gmw;
    tpc_gmw_job_t z_job;
    tpc_gmw_job_t w_job;
    tpc_gmw_material_t mat;
    uint16_t *r_z = NULL;
    uint16_t *r_w = NULL;
    uint32_t *R = NULL;
    int32_t *y_share = NULL;
    int32_t *w_in_val = NULL;
    uint8_t *z_in_priv = NULL;
    uint8_t *z_out_priv = NULL;
    uint8_t *w_in_priv = NULL;
    tpc_abits_t z_sec;
    tpc_abits_t z_in_p0;
    tpc_abits_t z_in_p1;
    tpc_abits_t w_sec;
    tpc_abits_t w_in_p0;
    tpc_abits_t w_in_p1;
    aw_t *flag_w = NULL;
    uint8_t *flag_v = NULL;
    uint8_t ctx[OFF_CTX_LEN];
    size_t a;
    size_t i;
#ifdef TPC_TESTING
    size_t fi;
#endif
    unsigned int bb;
    int rc = -1;

    memset(&z_sec, 0, sizeof(z_sec));
    memset(&z_in_p0, 0, sizeof(z_in_p0));
    memset(&z_in_p1, 0, sizeof(z_in_p1));
    memset(&w_sec, 0, sizeof(w_sec));
    memset(&w_in_p0, 0, sizeof(w_in_p0));
    memset(&w_in_p1, 0, sizeof(w_in_p1));
    if (in != NULL && A > 0U) {
        memset(in, 0, A * sizeof(*in));
    }
    if (o == NULL || P == NULL || in == NULL || o->dead || P->dead ||
        !P->has_key || A == 0U || P->p != o->p || P->id != o->id) {
        return -1;
    }
    p = o->p;
    lN = p->l * TPC_N;
    kN = p->k * TPC_N;
    G = p->gates;
    n = p->n;
    wb = p->w1_bits;
    nmask = (uint16_t)((1U << n) - 1U);
    nz = A * lN;
    nw_inst = A * kN;
    nw1 = wb * kN;
    nflags = A * (lN + 2U * kN);
    z_sec_stride = (size_t)(1U + 1U + (n - 1U));
    w_sec_stride = (size_t)(2U + wb + 1U + (n - 1U));
    if (off_group_begin(o, P) != 0) {
        goto done;
    }
    if (ensure_prep_circuits(o) != 0) {
        goto done;
    }
    if (tpc_gmw_init(&gmw, (int)o->id, o->net, o->bo, o->sec) != 0) {
        goto done;
    }

    /* 1. Generate all AND triples for the group in one batch. */
    z_tr = nz * (size_t)o->z_circ.num_and;
    w_tr = nw_inst * (size_t)o->w_circ.num_and;
    oh_tr = A * G * onehot_ands_per_gate(p);
    group_tr = z_tr + w_tr + oh_tr + 255U;
    if (off_pool_ensure(o, group_tr) != 0) {
        goto done;
    }

    r_z = (uint16_t *)malloc(nz * sizeof(uint16_t));
    r_w = (uint16_t *)malloc(nw_inst * sizeof(uint16_t));
    y_share = (int32_t *)malloc(nz * sizeof(int32_t));
    w_in_val = (int32_t *)malloc(nw_inst * sizeof(int32_t));
    if (r_z == NULL || r_w == NULL || y_share == NULL ||
        w_in_val == NULL) {
        goto done;
    }
    for (i = 0U; i < nz; i++) {
        r_z[i] = (uint16_t)(tpc_prg_u32(&o->prg) & nmask);
    }
    for (i = 0U; i < nw_inst; i++) {
        r_w[i] = (uint16_t)(tpc_prg_u32(&o->prg) & nmask);
    }

    /* 2. Evaluate z_coeff_nogate across all A l N coefficients. */
    if (o->id == 0U) {
        z_in_priv = (uint8_t *)malloc(nz * n);
        z_out_priv = (uint8_t *)malloc(nz * Z23_BITS);
        if (z_in_priv == NULL || z_out_priv == NULL) {
            goto done;
        }
        for (i = 0U; i < nz; i++) {
            write_bits_le(z_in_priv + i * n, r_z[i], n);
        }
    } else {
        R = (uint32_t *)malloc(nz * sizeof(uint32_t));
        z_in_priv = (uint8_t *)malloc(nz * (Z23_BITS + n));
        if (R == NULL || z_in_priv == NULL) {
            goto done;
        }
        for (i = 0U; i < nz; i++) {
            R[i] = (uint32_t)tpc_prg_mod_q(&o->prg);
        }
#ifdef TPC_TESTING
        if (off_fault(o, TPC_OFF_FAULT_NONCE_RANGE, &fi)) {
            R[fi % nz] = (TPC_Q_U32 + BAD_RANGE_OFFSET) & Z23_MASK;
        }
#endif
        for (i = 0U; i < nz; i++) {
            write_bits_le(z_in_priv + i * (Z23_BITS + n), R[i], Z23_BITS);
            write_bits_le(z_in_priv + i * (Z23_BITS + n) + Z23_BITS,
                          r_z[i], n);
        }
    }

    memset(&z_job, 0, sizeof(z_job));
    z_job.circuit = &o->z_circ;
    z_job.n_inst = nz;
    z_job.in_priv = z_in_priv;
    z_job.out_priv = z_out_priv;
    z_job.out_secret = &z_sec;
    z_job.out_in_p0 = &z_in_p0;
    z_job.out_in_p1 = &z_in_p1;

    memset(&mat, 0, sizeof(mat));
    mat.triples = &o->pool;
    mat.triple_pos = o->pool_pos;

    off_meter_begin(o, TPC_OFF_GMW);
    if (tpc_gmw_eval(&gmw, &z_job, &mat) != 0) {
        goto done;
    }
    o->pool_pos = mat.triple_pos;
    off_pool_discard_consumed(o);
    off_trim_heap();
    off_meter_ands(o, TPC_OFF_GMW, (uint64_t)z_tr);
    off_meter_end(o);

    /*
     * 3. Local nonce share conversion and A * y^i mod q.
     * P0 reduces every received 23-bit y0 modulo q before multiplying by A
     * so w^0 stays canonical even if P1 submitted an out-of-range R.
     */
    if (o->id == 0U) {
        for (i = 0U; i < nz; i++) {
            uint32_t y0 =
                read_bits_le(z_out_priv + i * Z23_BITS, Z23_BITS);
            y_share[i] = tpc_mod_q((int64_t)y0 - (int64_t)(p->gamma1 - 1));
        }
        for (a = 0U; a < A; a++) {
            tpc_fips_matvec(w_in_val + a * kN, P->a_ntt, y_share + a * lN,
                            p);
        }
#ifdef TPC_TESTING
        if (off_fault(o, TPC_OFF_FAULT_W0_RANGE, &fi)) {
            w_in_val[fi % nw_inst] =
                (int32_t)((TPC_Q_U32 + BAD_RANGE_OFFSET) & Z23_MASK);
        }
#endif
    } else {
        for (i = 0U; i < nz; i++) {
            y_share[i] = (int32_t)R[i];
        }
        for (a = 0U; a < A; a++) {
            tpc_fips_matvec(w_in_val + a * kN, P->a_ntt, y_share + a * lN,
                            p);
            for (i = 0U; i < kN; i++) {
                w_in_val[a * kN + i] =
                    tpc_mod_q(-(int64_t)w_in_val[a * kN + i]);
            }
        }
    }

    /* 4. Evaluate w_coeff_nogate across all A k N coefficients. */
    w_in_priv = (uint8_t *)malloc(nw_inst * (Z23_BITS + n));
    if (w_in_priv == NULL) {
        goto done;
    }
    for (i = 0U; i < nw_inst; i++) {
        write_bits_le(w_in_priv + i * (Z23_BITS + n),
                      (uint32_t)w_in_val[i], Z23_BITS);
        write_bits_le(w_in_priv + i * (Z23_BITS + n) + Z23_BITS, r_w[i],
                      n);
    }

    memset(&w_job, 0, sizeof(w_job));
    w_job.circuit = &o->w_circ;
    w_job.n_inst = nw_inst;
    w_job.in_priv = w_in_priv;
    w_job.out_secret = &w_sec;
    w_job.out_in_p0 = &w_in_p0;
    w_job.out_in_p1 = &w_in_p1;

    memset(&mat, 0, sizeof(mat));
    mat.triples = &o->pool;
    mat.triple_pos = o->pool_pos;

    off_meter_begin(o, TPC_OFF_GMW);
    if (tpc_gmw_eval(&gmw, &w_job, &mat) != 0) {
        goto done;
    }
    o->pool_pos = mat.triple_pos;
    off_pool_discard_consumed(o);
    off_trim_heap();
    off_meter_ands(o, TPC_OFF_GMW, (uint64_t)w_tr);
    off_meter_end(o);

    /*
     * 5. Single checked opening of all range flags of the group in order:
     * per attempt, flag(R), flag(w^0), flag(n^1). Any flag == 1 is fatal.
     */
    off_meter_begin(o, TPC_OFF_FLAGS);
    flag_w = (aw_t *)malloc(nflags * sizeof(aw_t));
    flag_v = (uint8_t *)malloc(nflags);
    if (flag_w == NULL || flag_v == NULL) {
        goto done;
    }
    {
        size_t pos = 0U;
        for (a = 0U; a < A; a++) {
            for (i = 0U; i < lN; i++) {
                flag_w[pos++] =
                    aw_get(&z_sec, (a * lN + i) * z_sec_stride);
            }
            for (i = 0U; i < kN; i++) {
                flag_w[pos++] =
                    aw_get(&w_sec, (a * kN + i) * w_sec_stride);
            }
            for (i = 0U; i < kN; i++) {
                flag_w[pos++] =
                    aw_get(&w_sec, (a * kN + i) * w_sec_stride + 1U);
            }
        }
    }
    off_ctx(o, ctx, OFF_CTX_FLAGS, o->grp, 0U);
    if (off_checked_open(o, ctx, nflags, flag_w, flag_v) != 0) {
        goto done;
    }
    off_meter_end(o);
    {
        uint8_t bad = 0U;
        for (i = 0U; i < nflags; i++) {
            bad = (uint8_t)(bad | flag_v[i]);
        }
        if (bad != 0U) {
            goto done;
        }
    }

    /* 6. Fill tpc_off_attempt_in_t for each attempt in the group. */
    for (a = 0U; a < A; a++) {
        in[a].y = (int32_t *)malloc(lN * sizeof(int32_t));
        in[a].w1_bits = (uint8_t *)calloc(TPC_BITVEC_BYTES(nw1), 1U);
        in[a].w1_mac =
            (tpc_block128_t *)malloc(nw1 * sizeof(tpc_block128_t));
        in[a].w1_key =
            (tpc_block128_t *)malloc(nw1 * sizeof(tpc_block128_t));
        in[a].r = (uint16_t *)malloc(G * sizeof(uint16_t));
        if (in[a].y == NULL || in[a].w1_bits == NULL ||
            in[a].w1_mac == NULL || in[a].w1_key == NULL ||
            in[a].r == NULL ||
            tpc_abits_alloc(&in[a].alpha, G * (n - 1U)) != 0 ||
            tpc_abits_alloc(&in[a].kbit, G) != 0 ||
            tpc_abits_alloc(&in[a].mask[0], G * n) != 0 ||
            tpc_abits_alloc(&in[a].mask[1], G * n) != 0) {
            goto done;
        }

        memcpy(in[a].y, y_share + a * lN, lN * sizeof(int32_t));
        memcpy(in[a].r, r_z + a * lN, lN * sizeof(uint16_t));
        memcpy(in[a].r + lN, r_w + a * kN, kN * sizeof(uint16_t));

        /* Authenticated w1 wires: coefficient outer, bit LSB-first inner.
         */
        for (i = 0U; i < kN; i++) {
            size_t base = (a * kN + i) * w_sec_stride + 2U;
            for (bb = 0U; bb < wb; bb++) {
                size_t wi = i * wb + bb;
                size_t si = base + bb;
                in[a].w1_bits[wi >> 3] =
                    (uint8_t)(in[a].w1_bits[wi >> 3] |
                              ((w_sec.bit[si] & 1U) << (wi & 7U)));
                in[a].w1_mac[wi] = tpc_block128_from_u64(
                    w_sec.mac[si].w[0], w_sec.mac[si].w[1]);
                in[a].w1_key[wi] = tpc_block128_from_u64(
                    w_sec.key[si].w[0], w_sec.key[si].w[1]);
            }
        }

        /* z-gate wires: K, alpha_low, and mask input wires (r0, r1). */
        for (i = 0U; i < lN; i++) {
            size_t zidx = a * lN + i;
            size_t sbase = zidx * z_sec_stride;
            copy_abit(&in[a].kbit, i, &z_sec, sbase + 1U);
            for (bb = 0U; bb + 1U < n; bb++) {
                copy_abit(&in[a].alpha, i * (n - 1U) + bb, &z_sec,
                          sbase + 2U + bb);
            }
            for (bb = 0U; bb < n; bb++) {
                copy_abit(&in[a].mask[0], i * n + bb, &z_in_p0,
                          zidx * n + bb);
                copy_abit(&in[a].mask[1], i * n + bb, &z_in_p1,
                          zidx * (Z23_BITS + n) + Z23_BITS + bb);
            }
        }

        /* w-gate wires: K, alpha_low, and mask input wires (r0, r1). */
        for (i = 0U; i < kN; i++) {
            size_t g = lN + i;
            size_t widx = a * kN + i;
            size_t sbase = widx * w_sec_stride + 2U + wb;
            copy_abit(&in[a].kbit, g, &w_sec, sbase);
            for (bb = 0U; bb + 1U < n; bb++) {
                copy_abit(&in[a].alpha, g * (n - 1U) + bb, &w_sec,
                          sbase + 1U + bb);
            }
            for (bb = 0U; bb < n; bb++) {
                copy_abit(&in[a].mask[0], g * n + bb, &w_in_p0,
                          widx * (Z23_BITS + n) + Z23_BITS + bb);
                copy_abit(&in[a].mask[1], g * n + bb, &w_in_p1,
                          widx * (Z23_BITS + n) + Z23_BITS + bb);
            }
        }
    }

    o->grp_open++;
    rc = 0;
done:
    if (rc != 0) {
        off_fail(o);
        tpc_party_retire(P);
        for (a = 0U; a < A; a++) {
            tpc_off_attempt_in_release(p, &in[a]);
        }
    }
    tpc_abits_release(&z_sec);
    tpc_abits_release(&z_in_p0);
    tpc_abits_release(&z_in_p1);
    tpc_abits_release(&w_sec);
    tpc_abits_release(&w_in_p0);
    tpc_abits_release(&w_in_p1);
    free(flag_w);
    free(flag_v);
    if (z_in_priv != NULL) {
        size_t zlen = (o->id == 0U) ? (nz * n) : (nz * (Z23_BITS + n));
        memset(z_in_priv, 0, zlen);
        free(z_in_priv);
    }
    if (z_out_priv != NULL) {
        memset(z_out_priv, 0, nz * Z23_BITS);
        free(z_out_priv);
    }
    if (w_in_priv != NULL) {
        memset(w_in_priv, 0, nw_inst * (Z23_BITS + n));
        free(w_in_priv);
    }
    if (R != NULL) {
        memset(R, 0, nz * sizeof(uint32_t));
        free(R);
    }
    if (r_z != NULL) {
        memset(r_z, 0, nz * sizeof(uint16_t));
        free(r_z);
    }
    if (r_w != NULL) {
        memset(r_w, 0, nw_inst * sizeof(uint16_t));
        free(r_w);
    }
    if (y_share != NULL) {
        memset(y_share, 0, nz * sizeof(int32_t));
        free(y_share);
    }
    if (w_in_val != NULL) {
        memset(w_in_val, 0, nw_inst * sizeof(int32_t));
        free(w_in_val);
    }
    off_trim_heap();
    return rc;
}

typedef struct {
    tpc_off_t *o;
    int lane_cur[3];
    tpc_off_meter_t lane_snap[3];
    int lane_paused[3];
    tpc_tinyot_stats_t lane_bo_pause[3];
} off_mux_hook_t;

static void off_mux_hook_init(off_mux_hook_t *h, tpc_off_t *o)
{
    memset(h, 0, sizeof(*h));
    h->o = o;
    h->lane_cur[0] = -1;
    h->lane_cur[1] = -1;
    h->lane_cur[2] = -1;
}

static void off_mux_on_enter(void *ctx, size_t lane)
{
    off_mux_hook_t *h = (off_mux_hook_t *)ctx;
    if (h->lane_paused[lane] && h->lane_cur[lane] >= 0 &&
        h->o->bo != NULL) {
        tpc_tinyot_stats_t now;
        const tpc_tinyot_stats_t *p = &h->lane_bo_pause[lane];
        tpc_off_meter_t *s = &h->lane_snap[lane];
        tpc_tinyot_get_stats(h->o->bo, &now);
        s->cot_sent += now.cot_sent - p->cot_sent;
        s->cot_recv += now.cot_recv - p->cot_recv;
        s->cots += now.cot_count - p->cot_count;
        s->cot_sync_rtts += now.cot_sync_rtts - p->cot_sync_rtts;
        s->cot_recv_after_send +=
            now.cot_recv_after_send - p->cot_recv_after_send;
        s->cot_recv_calls += now.cot_recv_calls - p->cot_recv_calls;
        s->cot_ferret_refills +=
            now.cot_ferret_refills - p->cot_ferret_refills;
    }
    h->lane_paused[lane] = 0;
    h->o->cur = h->lane_cur[lane];
    h->o->snap = h->lane_snap[lane];
}

static void off_mux_on_exit(void *ctx, size_t lane)
{
    off_mux_hook_t *h = (off_mux_hook_t *)ctx;
    h->lane_cur[lane] = h->o->cur;
    h->lane_snap[lane] = h->o->snap;
    if (h->lane_cur[lane] >= 0 && h->o->bo != NULL) {
        tpc_tinyot_get_stats(h->o->bo, &h->lane_bo_pause[lane]);
        h->lane_paused[lane] = 1;
    } else {
        h->lane_paused[lane] = 0;
    }
}

typedef struct {
    tpc_off_t *o;
    tpc_gmw_t *gmw;
    tpc_gmw_job_t *job;
    tpc_gmw_material_t *mat;
    size_t ands;
} gmw_lane_arg_t;

static int gmw_lane_fn(void *arg)
{
    gmw_lane_arg_t *a = (gmw_lane_arg_t *)arg;
    int rc;
    off_meter_begin(a->o, TPC_OFF_GMW);
    rc = tpc_gmw_eval(a->gmw, a->job, a->mat);
    if (rc == 0) {
        off_meter_ands(a->o, TPC_OFF_GMW, (uint64_t)a->ands);
    }
    off_meter_end(a->o);
    return rc;
}

typedef struct {
    tpc_off_t *o;
    size_t w_need_abits;
    tpc_abits_t *w_abits;
} wave1_aux_arg_t;

static int wave1_aux_fn(void *arg)
{
    wave1_aux_arg_t *a = (wave1_aux_arg_t *)arg;
    off_meter_begin(a->o, TPC_OFF_GMW);
    if (tpc_tinyot_abits(a->o->bo, a->w_need_abits, a->w_abits) != 0) {
        off_meter_end(a->o);
        return -1;
    }
    off_meter_end(a->o);
    return 0;
}

typedef struct {
    tpc_off_t *o;
    size_t nz;
    size_t g;
    const tpc_abits_t *alpha_z;
    aw_t *E_z;
    aw_t *Tlo_z;
    aw_t *Thi_z;
    off_tables_pre_t *tab_pre;
    tpc_abits_t *eq_abits;
} wave2_aux_arg_t;

static int wave2_aux_fn(void *arg)
{
    wave2_aux_arg_t *a = (wave2_aux_arg_t *)arg;

    /* 1. Random authenticated bits for F_Eq (256 bits; served from
     * leftover COTs before row COTs so no extra Ferret refill is
     * triggered). */
    off_meter_begin(a->o, TPC_OFF_EQ);
    if (tpc_tinyot_abits(a->o->bo, 256U, a->eq_abits) != 0) {
        off_meter_end(a->o);
        return -1;
    }
    off_meter_end(a->o);

    /* 2. Pi_Outer step 1: pure backend random authenticated bits for rows.
     */
    if (off_tables_step1_cots(a->o, a->g, a->tab_pre) != 0) {
        return -1;
    }

    /*
     * 3. One-hot vectors for z-gates (2/3 AND layers, no output opened;
     * intermediate Beaver openings are checked by w_circ's Phase 4 MAC
     * check).
     */
    off_meter_begin(a->o, TPC_OFF_ONEHOT);
    if (off_tables_onehot(a->o, a->nz, a->alpha_z, a->E_z, a->Tlo_z,
                          a->Thi_z, 0) != 0) {
        off_meter_end(a->o);
        return -1;
    }
    off_meter_end(a->o);
    return 0;
}

static int assemble_group_mask_bits(const tpc_params_t *p, size_t A,
                                    const tpc_abits_t *z_in_p0,
                                    const tpc_abits_t *z_in_p1,
                                    const tpc_abits_t *w_in_p0,
                                    const tpc_abits_t *w_in_p1,
                                    tpc_abits_t bits[2])
{
    const size_t lN = p->l * TPC_N;
    const size_t kN = p->k * TPC_N;
    const size_t G = p->gates;
    const unsigned int n = p->n;
    const size_t total = A * G * n;
    size_t a;
    size_t i;
    unsigned int bb;

    memset(bits, 0, 2U * sizeof(tpc_abits_t));
    if (tpc_abits_alloc(&bits[0], total) != 0 ||
        tpc_abits_alloc(&bits[1], total) != 0) {
        tpc_abits_release(&bits[0]);
        tpc_abits_release(&bits[1]);
        return -1;
    }
    for (a = 0U; a < A; a++) {
        size_t abase = a * G * n;
        for (i = 0U; i < lN; i++) {
            size_t zidx = a * lN + i;
            for (bb = 0U; bb < n; bb++) {
                copy_abit(&bits[0], abase + i * n + bb, z_in_p0,
                          zidx * n + bb);
                copy_abit(&bits[1], abase + i * n + bb, z_in_p1,
                          zidx * (Z23_BITS + n) + Z23_BITS + bb);
            }
        }
        for (i = 0U; i < kN; i++) {
            size_t widx = a * kN + i;
            size_t gidx = lN + i;
            for (bb = 0U; bb < n; bb++) {
                copy_abit(&bits[0], abase + gidx * n + bb, w_in_p0,
                          widx * (Z23_BITS + n) + Z23_BITS + bb);
                copy_abit(&bits[1], abase + gidx * n + bb, w_in_p1,
                          widx * (Z23_BITS + n) + Z23_BITS + bb);
            }
        }
    }
    return 0;
}

typedef struct {
    tpc_off_t *o;
    off_tables_pre_t *tab_pre;
    const tpc_abits_t *eq_abits;
} wave3_tab_arg_t;

static int wave3_tab_fn(void *arg)
{
    wave3_tab_arg_t *a = (wave3_tab_arg_t *)arg;
    return off_tables_steps2to7(a->o, a->tab_pre, a->eq_abits);
}

typedef struct {
    tpc_off_t *o;
    size_t g;
    const uint16_t *r;
    uint16_t *mac;
    uint16_t *key;
    const tpc_abits_t *bits;
} wave3_link_arg_t;

static int wave3_link_fn(void *arg)
{
    wave3_link_arg_t *a = (wave3_link_arg_t *)arg;
    off_meter_begin(a->o, TPC_OFF_COMMIT);
    if (off_gr_commit(a->o, a->g, a->r, a->mac, a->key) != 0) {
        off_meter_end(a->o);
        return -1;
    }
    off_meter_end(a->o);
    return off_link(a->o, a->g, a->r, a->mac, a->key, a->bits);
}

typedef struct {
    tpc_off_t *o;
    size_t nw_inst;
    const tpc_abits_t *alpha_w;
    aw_t *E_w;
    aw_t *Tlo_w;
    aw_t *Thi_w;
} wave3_oh_arg_t;

static int wave3_oh_fn(void *arg)
{
    wave3_oh_arg_t *a = (wave3_oh_arg_t *)arg;
    int rc;
    off_meter_begin(a->o, TPC_OFF_ONEHOT);
    rc = off_tables_onehot(a->o, a->nw_inst, a->alpha_w, a->E_w, a->Tlo_w,
                           a->Thi_w, 1);
    off_meter_end(a->o);
    return rc;
}

int tpc_off_prepare_group(tpc_off_t *o, tpc_party_t *P, size_t A,
                          uint32_t *atts)
{
    const tpc_params_t *p;
    size_t lN;
    size_t kN;
    size_t G;
    size_t g;
    unsigned int n;
    unsigned int wb;
    unsigned int l;
    uint16_t nmask;
    size_t nz;
    size_t nw_inst;
    size_t nw1;
    size_t nflags;
    size_t z_sec_stride;
    size_t w_sec_stride;
    size_t z_tr;
    size_t w_tr;
    size_t oh_tr;
    size_t group_tr;
    size_t z_need_abits = 0U;
    size_t w_need_abits = 0U;
    tpc_gmw_t gmw_z;
    tpc_gmw_t gmw_w;
    tpc_gmw_job_t z_job;
    tpc_gmw_job_t w_job;
    tpc_gmw_material_t z_mat;
    tpc_gmw_material_t w_mat;
    tpc_abits_t z_abits;
    tpc_abits_t w_abits;
    tpc_abits_t eq_abits;
    uint16_t *r_z = NULL;
    uint16_t *r_w = NULL;
    uint16_t *r = NULL;
    uint16_t *mac = NULL;
    uint16_t *key = NULL;
    uint32_t *R = NULL;
    int32_t *y_share = NULL;
    int32_t *w_in_val = NULL;
    uint8_t *z_in_priv = NULL;
    uint8_t *z_out_priv = NULL;
    uint8_t *w_in_priv = NULL;
    tpc_abits_t z_sec;
    tpc_abits_t z_in_p0;
    tpc_abits_t z_in_p1;
    tpc_abits_t w_sec;
    tpc_abits_t w_in_p0;
    tpc_abits_t w_in_p1;
    tpc_abits_t mask_bits[2];
    tpc_abits_t alpha_z;
    tpc_abits_t alpha_w;
    tpc_abits_t kbit;
    aw_t *E_z = NULL;
    aw_t *Tlo_z = NULL;
    aw_t *Thi_z = NULL;
    aw_t *E_w = NULL;
    aw_t *Tlo_w = NULL;
    aw_t *Thi_w = NULL;
    aw_t *E = NULL;
    aw_t *Tlo = NULL;
    aw_t *Thi = NULL;
    aw_t *flag_w = NULL;
    uint8_t *flag_v = NULL;
    uint8_t ctx[OFF_CTX_LEN];
    off_tables_pre_t tab_pre;
    tpc_attempt_data_t **ad = NULL;
    size_t a;
    size_t i;
    size_t t;
#ifdef TPC_TESTING
    size_t fi;
#endif
    unsigned int bb;
    int rc = -1;

    memset(&z_abits, 0, sizeof(z_abits));
    memset(&w_abits, 0, sizeof(w_abits));
    memset(&eq_abits, 0, sizeof(eq_abits));
    memset(&z_sec, 0, sizeof(z_sec));
    memset(&z_in_p0, 0, sizeof(z_in_p0));
    memset(&z_in_p1, 0, sizeof(z_in_p1));
    memset(&w_sec, 0, sizeof(w_sec));
    memset(&w_in_p0, 0, sizeof(w_in_p0));
    memset(&w_in_p1, 0, sizeof(w_in_p1));
    memset(mask_bits, 0, sizeof(mask_bits));
    memset(&alpha_z, 0, sizeof(alpha_z));
    memset(&alpha_w, 0, sizeof(alpha_w));
    memset(&kbit, 0, sizeof(kbit));
    memset(&tab_pre, 0, sizeof(tab_pre));

    if (o == NULL || P == NULL || atts == NULL || A == 0U || o->dead ||
        P->dead || !P->has_key || P->p != o->p || P->id != o->id) {
        return -1;
    }

    p = o->p;
    lN = p->l * TPC_N;
    kN = p->k * TPC_N;
    G = p->gates;
    g = A * G;
    n = p->n;
    wb = p->w1_bits;
    l = p->table_lo;
    nmask = (uint16_t)((1U << n) - 1U);
    nz = A * lN;
    nw_inst = A * kN;
    nw1 = wb * kN;
    nflags = A * (lN + 2U * kN);
    z_sec_stride = (size_t)(1U + 1U + (n - 1U));
    w_sec_stride = (size_t)(2U + wb + 1U + (n - 1U));

    if (off_group_begin(o, P) != 0) {
        goto done;
    }
    if (ensure_prep_circuits(o) != 0) {
        goto done;
    }
    if (tpc_gmw_init(&gmw_z, (int)o->id, o->net, o->bo, o->sec) != 0 ||
        tpc_gmw_init(&gmw_w, (int)o->id, o->net, o->bo, o->sec) != 0) {
        goto done;
    }

    /* 1. Generate all AND triples for the group in one batch. */
    z_tr = nz * (size_t)o->z_circ.num_and;
    w_tr = nw_inst * (size_t)o->w_circ.num_and;
    oh_tr = g * onehot_ands_per_gate(p);
    group_tr = z_tr + w_tr + oh_tr + 255U;
#ifdef TPC_TESTING
    if (o->test_pool_shortfall > 0U && o->test_pool_shortfall < group_tr) {
        group_tr -= o->test_pool_shortfall;
        o->test_pool_shortfall = 0U;
    }
#endif
    if (off_pool_ensure(o, group_tr) != 0) {
        goto done;
    }

    r_z = (uint16_t *)malloc(nz * sizeof(uint16_t));
    r_w = (uint16_t *)malloc(nw_inst * sizeof(uint16_t));
    r = (uint16_t *)malloc(g * sizeof(uint16_t));
    mac = (uint16_t *)malloc(TPC_MAC_REPS * g * TPC_GR_DEG *
                             sizeof(uint16_t));
    key = (uint16_t *)malloc(TPC_MAC_REPS * g * TPC_GR_DEG *
                             sizeof(uint16_t));
    y_share = (int32_t *)malloc(nz * sizeof(int32_t));
    w_in_val = (int32_t *)malloc(nw_inst * sizeof(int32_t));
    ad = (tpc_attempt_data_t **)calloc(A, sizeof(*ad));
    if (r_z == NULL || r_w == NULL || r == NULL || mac == NULL ||
        key == NULL || y_share == NULL || w_in_val == NULL || ad == NULL) {
        goto done;
    }
    for (i = 0U; i < nz; i++) {
        r_z[i] = (uint16_t)(tpc_prg_u32(&o->prg) & nmask);
    }
    for (i = 0U; i < nw_inst; i++) {
        r_w[i] = (uint16_t)(tpc_prg_u32(&o->prg) & nmask);
    }
    for (a = 0U; a < A; a++) {
        memcpy(r + a * G, r_z + a * lN, lN * sizeof(uint16_t));
        memcpy(r + a * G + lN, r_w + a * kN, kN * sizeof(uint16_t));
    }

    /* Prepare z_coeff_nogate private inputs. */
    if (o->id == 0U) {
        z_in_priv = (uint8_t *)malloc(nz * n);
        z_out_priv = (uint8_t *)malloc(nz * Z23_BITS);
        if (z_in_priv == NULL || z_out_priv == NULL) {
            goto done;
        }
        for (i = 0U; i < nz; i++) {
            write_bits_le(z_in_priv + i * n, r_z[i], n);
        }
    } else {
        R = (uint32_t *)malloc(nz * sizeof(uint32_t));
        z_in_priv = (uint8_t *)malloc(nz * (Z23_BITS + n));
        if (R == NULL || z_in_priv == NULL) {
            goto done;
        }
        for (i = 0U; i < nz; i++) {
            R[i] = (uint32_t)tpc_prg_mod_q(&o->prg);
        }
#ifdef TPC_TESTING
        if (off_fault(o, TPC_OFF_FAULT_NONCE_RANGE, &fi)) {
            R[fi % nz] = (TPC_Q_U32 + BAD_RANGE_OFFSET) & Z23_MASK;
        }
#endif
        for (i = 0U; i < nz; i++) {
            write_bits_le(z_in_priv + i * (Z23_BITS + n), R[i], Z23_BITS);
            write_bits_le(z_in_priv + i * (Z23_BITS + n) + Z23_BITS,
                          r_z[i], n);
        }
    }

    memset(&z_job, 0, sizeof(z_job));
    z_job.circuit = &o->z_circ;
    z_job.n_inst = nz;
    z_job.in_priv = z_in_priv;
    z_job.out_priv = z_out_priv;
    z_job.out_secret = &z_sec;
    z_job.out_in_p0 = &z_in_p0;
    z_job.out_in_p1 = &z_in_p1;

    memset(&w_job, 0, sizeof(w_job));
    w_job.circuit = &o->w_circ;
    w_job.n_inst = nw_inst;

    if (tpc_gmw_material_needed(&z_job, 1U, NULL, &z_need_abits) != 0 ||
        tpc_gmw_material_needed(&w_job, 1U, NULL, &w_need_abits) != 0) {
        goto done;
    }

    /* Pre-generate z_circ random authenticated bits so Wave 1 Lane 0 uses
     * no Ferret calls while Wave 1 Lane 1 pre-generates w_abits. */
    off_meter_begin(o, TPC_OFF_GMW);
    if (tpc_tinyot_abits(o->bo, z_need_abits, &z_abits) != 0) {
        off_meter_end(o);
        goto done;
    }
    off_meter_end(o);

    /* Wave 1: z_circ || w_abits. */
    memset(&z_mat, 0, sizeof(z_mat));
    z_mat.triples = &o->pool;
    z_mat.triple_pos = o->pool_pos;
    z_mat.abits = &z_abits;
    z_mat.abit_pos = 0U;
    o->pool_pos += z_tr;
    {
        off_mux_hook_t hook;
        gmw_lane_arg_t l0;
        wave1_aux_arg_t l1;
        tpc_net_mux_task_t tasks[2];
        int mrc;

        off_mux_hook_init(&hook, o);
        l0.o = o;
        l0.gmw = &gmw_z;
        l0.job = &z_job;
        l0.mat = &z_mat;
        l0.ands = z_tr;

        l1.o = o;
        l1.w_need_abits = w_need_abits;
        l1.w_abits = &w_abits;

        tasks[0].fn = gmw_lane_fn;
        tasks[0].arg = &l0;
        tasks[0].on_enter = off_mux_on_enter;
        tasks[0].on_exit = off_mux_on_exit;
        tasks[0].hook_ctx = &hook;

        tasks[1].fn = wave1_aux_fn;
        tasks[1].arg = &l1;
        tasks[1].on_enter = off_mux_on_enter;
        tasks[1].on_exit = off_mux_on_exit;
        tasks[1].hook_ctx = &hook;

        o->lanes_active = 1;
        mrc = tpc_net_mux_run(o->net, tasks, 2U);
        o->lanes_active = 0;
        o->cur = -1;
        if (mrc != 0 || tpc_tinyot_pending_count(o->bo) != 0U) {
            goto done;
        }
    }
    tpc_abits_release(&z_abits);
    off_pool_discard_consumed(o);
    off_trim_heap();

    /* Local nonce share conversion and A * y^i mod q (T3 -> T4). */
    if (o->id == 0U) {
        for (i = 0U; i < nz; i++) {
            uint32_t y0 =
                read_bits_le(z_out_priv + i * Z23_BITS, Z23_BITS);
            y_share[i] = tpc_mod_q((int64_t)y0 - (int64_t)(p->gamma1 - 1));
        }
        for (a = 0U; a < A; a++) {
            tpc_fips_matvec(w_in_val + a * kN, P->a_ntt, y_share + a * lN,
                            p);
        }
#ifdef TPC_TESTING
        if (off_fault(o, TPC_OFF_FAULT_W0_RANGE, &fi)) {
            w_in_val[fi % nw_inst] =
                (int32_t)((TPC_Q_U32 + BAD_RANGE_OFFSET) & Z23_MASK);
        }
#endif
    } else {
        for (i = 0U; i < nz; i++) {
            y_share[i] = (int32_t)R[i];
        }
        for (a = 0U; a < A; a++) {
            tpc_fips_matvec(w_in_val + a * kN, P->a_ntt, y_share + a * lN,
                            p);
            for (i = 0U; i < kN; i++) {
                w_in_val[a * kN + i] =
                    tpc_mod_q(-(int64_t)w_in_val[a * kN + i]);
            }
        }
    }

    w_in_priv = (uint8_t *)malloc(nw_inst * (Z23_BITS + n));
    if (w_in_priv == NULL) {
        goto done;
    }
    for (i = 0U; i < nw_inst; i++) {
        write_bits_le(w_in_priv + i * (Z23_BITS + n),
                      (uint32_t)w_in_val[i], Z23_BITS);
        write_bits_le(w_in_priv + i * (Z23_BITS + n) + Z23_BITS, r_w[i],
                      n);
    }

    /* Extract z-gate alpha_low wires for one-hot(alpha_z) in Wave 2. */
    if (tpc_abits_alloc(&alpha_z, nz * (n - 1U)) != 0) {
        goto done;
    }
    for (i = 0U; i < nz; i++) {
        size_t sbase = i * z_sec_stride;
        for (bb = 0U; bb + 1U < n; bb++) {
            copy_abit(&alpha_z, i * (n - 1U) + bb, &z_sec,
                      sbase + 2U + bb);
        }
    }
    E_z = (aw_t *)malloc(nz * 16U * sizeof(aw_t));
    Tlo_z = (aw_t *)malloc(nz * l * sizeof(aw_t));
    Thi_z = (aw_t *)malloc(nz * 16U * sizeof(aw_t));
    if (E_z == NULL || Tlo_z == NULL || Thi_z == NULL) {
        goto done;
    }

    w_job.in_priv = w_in_priv;
    w_job.out_secret = &w_sec;
    w_job.out_in_p0 = &w_in_p0;
    w_job.out_in_p1 = &w_in_p1;

    /* Wave 2: w_circ || (row COTs, F_Eq random abits, one-hot(alpha_z)).
     * Nothing is opened before P3 range flags, and neither commitments nor
     * table-gate products run before P3 range flags pass. */
    memset(&w_mat, 0, sizeof(w_mat));
    w_mat.triples = &o->pool;
    w_mat.triple_pos = o->pool_pos;
    w_mat.abits = &w_abits;
    w_mat.abit_pos = 0U;
    o->pool_pos += w_tr;
    o->pool_discard_hold = 1;
    {
        off_mux_hook_t hook;
        gmw_lane_arg_t l0;
        wave2_aux_arg_t l1;
        tpc_net_mux_task_t tasks[2];
        int mrc;

        off_mux_hook_init(&hook, o);
        l0.o = o;
        l0.gmw = &gmw_w;
        l0.job = &w_job;
        l0.mat = &w_mat;
        l0.ands = w_tr;

        l1.o = o;
        l1.nz = nz;
        l1.g = g;
        l1.alpha_z = &alpha_z;
        l1.E_z = E_z;
        l1.Tlo_z = Tlo_z;
        l1.Thi_z = Thi_z;
        l1.tab_pre = &tab_pre;
        l1.eq_abits = &eq_abits;

        tasks[0].fn = gmw_lane_fn;
        tasks[0].arg = &l0;
        tasks[0].on_enter = off_mux_on_enter;
        tasks[0].on_exit = off_mux_on_exit;
        tasks[0].hook_ctx = &hook;

        tasks[1].fn = wave2_aux_fn;
        tasks[1].arg = &l1;
        tasks[1].on_enter = off_mux_on_enter;
        tasks[1].on_exit = off_mux_on_exit;
        tasks[1].hook_ctx = &hook;

        o->lanes_active = 1;
        mrc = tpc_net_mux_run(o->net, tasks, 2U);
        o->lanes_active = 0;
        o->pool_discard_hold = 0;
        o->cur = -1;
        if (mrc != 0 || tpc_tinyot_pending_count(o->bo) != 0U) {
            goto done;
        }
    }
    tpc_abits_release(&w_abits);
    tpc_abits_release(&alpha_z);
    off_pool_discard_consumed(o);
    off_trim_heap();

    /*
     * P3: single checked opening of all range flags of the group (flag(R),
     * flag(w^0), flag(n^1)). Any nonzero flag or MAC mismatch aborts
     * before commitments or table-gate products execute.
     */
    off_meter_begin(o, TPC_OFF_FLAGS);
    flag_w = (aw_t *)malloc(nflags * sizeof(aw_t));
    flag_v = (uint8_t *)malloc(nflags);
    if (flag_w == NULL || flag_v == NULL) {
        goto done;
    }
    {
        size_t pos = 0U;
        for (a = 0U; a < A; a++) {
            for (i = 0U; i < lN; i++) {
                flag_w[pos++] =
                    aw_get(&z_sec, (a * lN + i) * z_sec_stride);
            }
            for (i = 0U; i < kN; i++) {
                flag_w[pos++] =
                    aw_get(&w_sec, (a * kN + i) * w_sec_stride);
            }
            for (i = 0U; i < kN; i++) {
                flag_w[pos++] =
                    aw_get(&w_sec, (a * kN + i) * w_sec_stride + 1U);
            }
        }
    }
    off_ctx(o, ctx, OFF_CTX_FLAGS, o->grp, 0U);
    if (off_checked_open(o, ctx, nflags, flag_w, flag_v) != 0) {
        goto done;
    }
    off_meter_end(o);
    {
        uint8_t bad = 0U;
        for (i = 0U; i < nflags; i++) {
            bad = (uint8_t)(bad | flag_v[i]);
        }
        if (bad != 0U) {
            goto done;
        }
    }
    off_zeroize(flag_w, nflags * sizeof(aw_t));
    free(flag_w);
    flag_w = NULL;
    off_zeroize(flag_v, nflags);
    free(flag_v);
    flag_v = NULL;

    /* Assemble mask input bits and w-gate alpha_low for Wave 3. */
    if (assemble_group_mask_bits(p, A, &z_in_p0, &z_in_p1, &w_in_p0,
                                 &w_in_p1, mask_bits) != 0) {
        goto done;
    }
    tpc_abits_release(&z_in_p0);
    tpc_abits_release(&z_in_p1);
    tpc_abits_release(&w_in_p0);
    tpc_abits_release(&w_in_p1);

    if (tpc_abits_alloc(&alpha_w, nw_inst * (n - 1U)) != 0) {
        goto done;
    }
    for (i = 0U; i < nw_inst; i++) {
        size_t sbase = i * w_sec_stride + 2U + wb;
        for (bb = 0U; bb + 1U < n; bb++) {
            copy_abit(&alpha_w, i * (n - 1U) + bb, &w_sec,
                      sbase + 1U + bb);
        }
    }
    E_w = (aw_t *)malloc(nw_inst * 16U * sizeof(aw_t));
    Tlo_w = (aw_t *)malloc(nw_inst * l * sizeof(aw_t));
    Thi_w = (aw_t *)malloc(nw_inst * 16U * sizeof(aw_t));
    if (E_w == NULL || Tlo_w == NULL || Thi_w == NULL) {
        goto done;
    }

    /*
     * Wave 3 (strictly after range flags passed):
     *   Lane 0: Pi_Outer steps 2-7 (row products, chi, checks, F_Eq, pi)
     *   Lane 1: Commit[r] + Pi_Dual (only lane calling Ferret in Wave 3)
     *   Lane 2: one-hot(alpha_w) + check
     */
    o->pool_discard_hold = 1;
    {
        off_mux_hook_t hook;
        wave3_tab_arg_t l0;
        wave3_link_arg_t l1;
        wave3_oh_arg_t l2;
        tpc_net_mux_task_t tasks[3];
        int mrc;

        off_mux_hook_init(&hook, o);
        l0.o = o;
        l0.tab_pre = &tab_pre;
        l0.eq_abits = &eq_abits;

        l1.o = o;
        l1.g = g;
        l1.r = r;
        l1.mac = mac;
        l1.key = key;
        l1.bits = mask_bits;

        l2.o = o;
        l2.nw_inst = nw_inst;
        l2.alpha_w = &alpha_w;
        l2.E_w = E_w;
        l2.Tlo_w = Tlo_w;
        l2.Thi_w = Thi_w;

        tasks[0].fn = wave3_tab_fn;
        tasks[0].arg = &l0;
        tasks[0].on_enter = off_mux_on_enter;
        tasks[0].on_exit = off_mux_on_exit;
        tasks[0].hook_ctx = &hook;

        tasks[1].fn = wave3_link_fn;
        tasks[1].arg = &l1;
        tasks[1].on_enter = off_mux_on_enter;
        tasks[1].on_exit = off_mux_on_exit;
        tasks[1].hook_ctx = &hook;

        tasks[2].fn = wave3_oh_fn;
        tasks[2].arg = &l2;
        tasks[2].on_enter = off_mux_on_enter;
        tasks[2].on_exit = off_mux_on_exit;
        tasks[2].hook_ctx = &hook;

        o->lanes_active = 1;
        mrc = tpc_net_mux_run(o->net, tasks, 3U);
        o->lanes_active = 0;
        o->pool_discard_hold = 0;
        o->cur = -1;
        if (mrc != 0 || tpc_tinyot_pending_count(o->bo) != 0U) {
            goto done;
        }
    }
    tpc_abits_release(&eq_abits);
    tpc_abits_release(&mask_bits[0]);
    tpc_abits_release(&mask_bits[1]);
    tpc_abits_release(&alpha_w);
    off_pool_discard_consumed(o);

    /* Combine z- and w-gate one-hot vectors and K bits in attempt order.
     */
    E = (aw_t *)malloc(g * 16U * sizeof(aw_t));
    Tlo = (aw_t *)malloc(g * l * sizeof(aw_t));
    Thi = (aw_t *)malloc(g * 16U * sizeof(aw_t));
    if (E == NULL || Tlo == NULL || Thi == NULL ||
        tpc_abits_alloc(&kbit, g) != 0) {
        goto done;
    }
    for (a = 0U; a < A; a++) {
        memcpy(E + (a * G) * 16U, E_z + (a * lN) * 16U,
               lN * 16U * sizeof(aw_t));
        memcpy(E + (a * G + lN) * 16U, E_w + (a * kN) * 16U,
               kN * 16U * sizeof(aw_t));
        memcpy(Tlo + (a * G) * l, Tlo_z + (a * lN) * l,
               lN * l * sizeof(aw_t));
        memcpy(Tlo + (a * G + lN) * l, Tlo_w + (a * kN) * l,
               kN * l * sizeof(aw_t));
        memcpy(Thi + (a * G) * 16U, Thi_z + (a * lN) * 16U,
               lN * 16U * sizeof(aw_t));
        memcpy(Thi + (a * G + lN) * 16U, Thi_w + (a * kN) * 16U,
               kN * 16U * sizeof(aw_t));
        for (i = 0U; i < lN; i++) {
            copy_abit(&kbit, a * G + i, &z_sec,
                      (a * lN + i) * z_sec_stride + 1U);
        }
        for (i = 0U; i < kN; i++) {
            copy_abit(&kbit, a * G + lN + i, &w_sec,
                      (a * kN + i) * w_sec_stride + 2U + wb);
        }
    }
    off_zeroize(E_z, nz * 16U * sizeof(aw_t));
    free(E_z);
    E_z = NULL;
    off_zeroize(Tlo_z, nz * l * sizeof(aw_t));
    free(Tlo_z);
    Tlo_z = NULL;
    off_zeroize(Thi_z, nz * 16U * sizeof(aw_t));
    free(Thi_z);
    Thi_z = NULL;
    off_zeroize(E_w, nw_inst * 16U * sizeof(aw_t));
    free(E_w);
    E_w = NULL;
    off_zeroize(Tlo_w, nw_inst * l * sizeof(aw_t));
    free(Tlo_w);
    Tlo_w = NULL;
    off_zeroize(Thi_w, nw_inst * 16U * sizeof(aw_t));
    free(Thi_w);
    Thi_w = NULL;
    tpc_abits_release(&z_sec);

    /* Pi_Outer steps 8-11: streaming checked row opening and table
     * assembly directly into ad[0..A). */
    if (off_tables_post(o, g, E, Tlo, Thi, &kbit, &tab_pre, NULL, ad, A) !=
        0) {
        goto done;
    }
    tpc_abits_release(&kbit);
    off_zeroize(E, g * 16U * sizeof(aw_t));
    free(E);
    E = NULL;
    off_zeroize(Tlo, g * l * sizeof(aw_t));
    free(Tlo);
    Tlo = NULL;
    off_zeroize(Thi, g * 16U * sizeof(aw_t));
    free(Thi);
    Thi = NULL;

    /* P5: every check of P1-P4 passed; populate and record all attempts.
     */
    for (a = 0U; a < A; a++) {
        tpc_attempt_data_t *d = ad[a];
        if (d == NULL) {
            goto done;
        }
        memcpy(d->y, y_share + a * lN, lN * sizeof(int32_t));
        memset(d->w1_bits, 0, TPC_BITVEC_BYTES(nw1));
        for (i = 0U; i < kN; i++) {
            size_t base = (a * kN + i) * w_sec_stride + 2U;
            for (bb = 0U; bb < wb; bb++) {
                size_t wi = i * wb + bb;
                size_t si = base + bb;
                d->w1_bits[wi >> 3] =
                    (uint8_t)(d->w1_bits[wi >> 3] |
                              ((w_sec.bit[si] & 1U) << (wi & 7U)));
                d->w1_mac[wi] = tpc_block128_from_u64(w_sec.mac[si].w[0],
                                                      w_sec.mac[si].w[1]);
                d->w1_key[wi] = tpc_block128_from_u64(w_sec.key[si].w[0],
                                                      w_sec.key[si].w[1]);
            }
        }
        memcpy(d->r, r + a * G, G * sizeof(uint16_t));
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
    o->lanes_active = 0;
    o->pool_discard_hold = 0;
    if (rc != 0) {
        off_fail(o);
        tpc_party_retire(P);
    }
    if (ad != NULL) {
        for (a = 0U; a < A; a++) {
            tpc_attempt_free(p, ad[a]);
        }
        free(ad);
    }
    off_tables_pre_release(&tab_pre);
    tpc_abits_release(&z_abits);
    tpc_abits_release(&w_abits);
    tpc_abits_release(&eq_abits);
    tpc_abits_release(&z_sec);
    tpc_abits_release(&z_in_p0);
    tpc_abits_release(&z_in_p1);
    tpc_abits_release(&w_sec);
    tpc_abits_release(&w_in_p0);
    tpc_abits_release(&w_in_p1);
    tpc_abits_release(&mask_bits[0]);
    tpc_abits_release(&mask_bits[1]);
    tpc_abits_release(&alpha_z);
    tpc_abits_release(&alpha_w);
    tpc_abits_release(&kbit);
    if (E_z != NULL) {
        off_zeroize(E_z, nz * 16U * sizeof(aw_t));
        free(E_z);
    }
    if (Tlo_z != NULL) {
        off_zeroize(Tlo_z, nz * l * sizeof(aw_t));
        free(Tlo_z);
    }
    if (Thi_z != NULL) {
        off_zeroize(Thi_z, nz * 16U * sizeof(aw_t));
        free(Thi_z);
    }
    if (E_w != NULL) {
        off_zeroize(E_w, nw_inst * 16U * sizeof(aw_t));
        free(E_w);
    }
    if (Tlo_w != NULL) {
        off_zeroize(Tlo_w, nw_inst * l * sizeof(aw_t));
        free(Tlo_w);
    }
    if (Thi_w != NULL) {
        off_zeroize(Thi_w, nw_inst * 16U * sizeof(aw_t));
        free(Thi_w);
    }
    if (E != NULL) {
        off_zeroize(E, g * 16U * sizeof(aw_t));
        free(E);
    }
    if (Tlo != NULL) {
        off_zeroize(Tlo, g * l * sizeof(aw_t));
        free(Tlo);
    }
    if (Thi != NULL) {
        off_zeroize(Thi, g * 16U * sizeof(aw_t));
        free(Thi);
    }
    if (flag_w != NULL) {
        off_zeroize(flag_w, nflags * sizeof(aw_t));
        free(flag_w);
    }
    if (flag_v != NULL) {
        off_zeroize(flag_v, nflags);
        free(flag_v);
    }
    if (z_in_priv != NULL) {
        size_t zlen = (o->id == 0U) ? (nz * n) : (nz * (Z23_BITS + n));
        off_zeroize(z_in_priv, zlen);
        free(z_in_priv);
    }
    if (z_out_priv != NULL) {
        off_zeroize(z_out_priv, nz * Z23_BITS);
        free(z_out_priv);
    }
    if (w_in_priv != NULL) {
        off_zeroize(w_in_priv, nw_inst * (Z23_BITS + n));
        free(w_in_priv);
    }
    if (R != NULL) {
        off_zeroize(R, nz * sizeof(uint32_t));
        free(R);
    }
    if (r_z != NULL) {
        off_zeroize(r_z, nz * sizeof(uint16_t));
        free(r_z);
    }
    if (r_w != NULL) {
        off_zeroize(r_w, nw_inst * sizeof(uint16_t));
        free(r_w);
    }
    if (r != NULL) {
        off_zeroize(r, g * sizeof(uint16_t));
        free(r);
    }
    if (mac != NULL) {
        off_zeroize(mac, TPC_MAC_REPS * g * TPC_GR_DEG * sizeof(uint16_t));
        free(mac);
    }
    if (key != NULL) {
        off_zeroize(key, TPC_MAC_REPS * g * TPC_GR_DEG * sizeof(uint16_t));
        free(key);
    }
    if (y_share != NULL) {
        off_zeroize(y_share, nz * sizeof(int32_t));
        free(y_share);
    }
    if (w_in_val != NULL) {
        off_zeroize(w_in_val, nw_inst * sizeof(int32_t));
        free(w_in_val);
    }
    off_trim_heap();
    return rc;
}
