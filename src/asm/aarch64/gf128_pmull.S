/*
 * Hand-written AArch64 PMULL/PMULL2 assembly kernels for GF(2^128)
 * modulo x^128 + x^7 + x^2 + x + 1 (polynomial constant 0x87):
 *   - tpc_f128_horner_pmull_asm
 *   - tpc_f128_mul_batch_pmull_asm
 *   - tpc_f128_mul_add_batch_pmull_asm
 *
 * Schedule summary (32 NEON v-registers, zero stack spills in hot loops):
 *   - Horner uses 8-element blocks with rv[0..7] = r^1..r^8 pinned in
 *     v16..v23 and packed Karatsuba half-XOR pairs rx[0..7] pinned in
 *     v24..v27 (lane 0 for even index via pmull, lane 1 for odd index via
 *     pmull2). Constant poly=(0x87,0x87) stays in v28, zero in v29, and
 *     running accumulator `acc` in v30.
 *   - For each loaded pair (v6, v7), `uzp1 + uzp2 + eor` computes both
 *     elements' Karatsuba half-XORs in 3 instructions instead of 4.
 *   - Six independent pmull/pmull2 instructions per pair execute into
 *     separate temporaries v10..v15 and fold into dual accumulator triples
 *     (v0..v2) and (v3..v5), hiding pmull latency. Element 7 absorbs `acc`
 *     last, after 18 independent pmull/pmull2 operations.
 *   - Batch mul and mul_add unroll 2x with ldp/stp, paired uzp1+uzp2+eor
 *     Karatsuba XORs, and interleaved pmull/pmull2 pipelines.
 */

#if defined(TPC_USE_ASM) && defined(__aarch64__) && defined(__ARM_NEON) && \
    (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_AES))

.text

/* Single GF(2^128) multiply: dst = a * b. poly = (0x87,0x87), zero = 0. */
.macro GF128_MUL_A64 dst, a, b, poly, zero, t0, t1, t2, t3
    ext     \t0\().16b, \a\().16b, \a\().16b, #8
    ext     \t1\().16b, \b\().16b, \b\().16b, #8
    pmull   \t2\().1q, \a\().1d, \b\().1d
    pmull2  \t3\().1q, \a\().2d, \b\().2d
    eor     \t0\().16b, \t0\().16b, \a\().16b
    eor     \t1\().16b, \t1\().16b, \b\().16b
    pmull   \t0\().1q, \t0\().1d, \t1\().1d
    eor     \t1\().16b, \t2\().16b, \t3\().16b
    eor     \t0\().16b, \t0\().16b, \t1\().16b
    ext     \t1\().16b, \zero\().16b, \t0\().16b, #8
    ext     \t0\().16b, \t0\().16b, \zero\().16b, #8
    eor     \t2\().16b, \t2\().16b, \t1\().16b
    eor     \t3\().16b, \t3\().16b, \t0\().16b
    pmull2  \t0\().1q, \t3\().2d, \poly\().2d
    ext     \t1\().16b, \zero\().16b, \t0\().16b, #8
    ext     \t0\().16b, \t0\().16b, \zero\().16b, #8
    eor     \t2\().16b, \t2\().16b, \t1\().16b
    eor     \t3\().16b, \t3\().16b, \t0\().16b
    pmull   \t0\().1q, \t3\().1d, \poly\().1d
    eor     \dst\().16b, \t2\().16b, \t0\().16b
.endm

/*
 * Interleaved 2-way GF(2^128) multiply by common scalar b (with bx in d[0]
 * and d[1] of b_xor): dst0 = a0 * b, dst1 = a1 * b.
 */
.macro GF128_MUL2_SCALAR_A64 dst0, dst1, a0, a1, b, bx, poly, zero, \
                             lo0, hi0, m0, lo1, hi1, m1, t0, t1
    uzp1    \t0\().2d, \a0\().2d, \a1\().2d
    uzp2    \t1\().2d, \a0\().2d, \a1\().2d
    pmull   \lo0\().1q, \a0\().1d, \b\().1d
    pmull   \lo1\().1q, \a1\().1d, \b\().1d
    pmull2  \hi0\().1q, \a0\().2d, \b\().2d
    pmull2  \hi1\().1q, \a1\().2d, \b\().2d
    eor     \t0\().16b, \t0\().16b, \t1\().16b
    pmull   \m0\().1q, \t0\().1d, \bx\().1d
    pmull2  \m1\().1q, \t0\().2d, \bx\().2d
    eor     \t0\().16b, \lo0\().16b, \hi0\().16b
    eor     \t1\().16b, \lo1\().16b, \hi1\().16b
    eor     \m0\().16b, \m0\().16b, \t0\().16b
    eor     \m1\().16b, \m1\().16b, \t1\().16b
    ext     \t0\().16b, \zero\().16b, \m0\().16b, #8
    ext     \t1\().16b, \zero\().16b, \m1\().16b, #8
    ext     \m0\().16b, \m0\().16b, \zero\().16b, #8
    ext     \m1\().16b, \m1\().16b, \zero\().16b, #8
    eor     \lo0\().16b, \lo0\().16b, \t0\().16b
    eor     \lo1\().16b, \lo1\().16b, \t1\().16b
    eor     \hi0\().16b, \hi0\().16b, \m0\().16b
    eor     \hi1\().16b, \hi1\().16b, \m1\().16b
    pmull2  \m0\().1q, \hi0\().2d, \poly\().2d
    pmull2  \m1\().1q, \hi1\().2d, \poly\().2d
    ext     \t0\().16b, \zero\().16b, \m0\().16b, #8
    ext     \t1\().16b, \zero\().16b, \m1\().16b, #8
    ext     \m0\().16b, \m0\().16b, \zero\().16b, #8
    ext     \m1\().16b, \m1\().16b, \zero\().16b, #8
    eor     \lo0\().16b, \lo0\().16b, \t0\().16b
    eor     \lo1\().16b, \lo1\().16b, \t1\().16b
    eor     \hi0\().16b, \hi0\().16b, \m0\().16b
    eor     \hi1\().16b, \hi1\().16b, \m1\().16b
    pmull   \m0\().1q, \hi0\().1d, \poly\().1d
    pmull   \m1\().1q, \hi1\().1d, \poly\().1d
    eor     \dst0\().16b, \lo0\().16b, \m0\().16b
    eor     \dst1\().16b, \lo1\().16b, \m1\().16b
.endm

/* =========================================================================
 * void tpc_f128_horner_pmull_asm(tpc_gf_t *out, const tpc_gf_t *v,
 *                                size_t cnt, const tpc_gf_t *r)
 *   x0 = out, x1 = v, x2 = cnt, x3 = r
 * =========================================================================
 */
.balign 16
.globl tpc_f128_horner_pmull_asm
.type tpc_f128_horner_pmull_asm, %function
tpc_f128_horner_pmull_asm:
    .cfi_startproc
    movi    v30.16b, #0                     /* acc = 0 */
    cbz     x2, .La64_horner_store_nosave

    mov     x9, #0x87
    dup     v28.2d, x9                      /* poly = (0x87, 0x87) */
    movi    v29.16b, #0                     /* zero = (0, 0) */
    ldr     q16, [x3]                       /* v16 = r^1 */
    cmp     x2, #8
    b.lo    .La64_horner_tail1_nosave

    /* Save callee-saved d8..d15 (lower 64 bits of v8..v15 per AAPCS64). */
    stp     d8,  d9,  [sp, #-64]!
    .cfi_def_cfa_offset 64
    .cfi_offset d8, -64
    .cfi_offset d9, -56
    stp     d10, d11, [sp, #16]
    .cfi_offset d10, -48
    .cfi_offset d11, -40
    stp     d12, d13, [sp, #32]
    .cfi_offset d12, -32
    .cfi_offset d13, -24
    stp     d14, d15, [sp, #48]
    .cfi_offset d14, -16
    .cfi_offset d15, -8

    /* Build rv[0..7] = r^1..r^8 in v16..v23 by interleaved doubling. */
    GF128_MUL_A64 v17, v16, v16, v28, v29, v0, v1, v2, v3   /* r^2 */

    /* (r^3, r^4) = (r^1, r^2) * r^2 */
    ext     v14.16b, v17.16b, v17.16b, #8
    eor     v14.16b, v14.16b, v17.16b
    dup     v14.2d, v14.d[0]
    GF128_MUL2_SCALAR_A64 v18, v19, v16, v17, v17, v14, v28, v29, \
                          v0, v1, v2, v3, v4, v5, v6, v7

    /* (r^5..r^8) = (r^1..r^4) * r^4 */
    ext     v14.16b, v19.16b, v19.16b, #8
    eor     v14.16b, v14.16b, v19.16b
    dup     v14.2d, v14.d[0]
    GF128_MUL2_SCALAR_A64 v20, v21, v16, v17, v19, v14, v28, v29, \
                          v0, v1, v2, v3, v4, v5, v6, v7
    GF128_MUL2_SCALAR_A64 v22, v23, v18, v19, v19, v14, v28, v29, \
                          v0, v1, v2, v3, v4, v5, v6, v7

    /* Pack Karatsuba half-XOR pairs into v24..v27 (3 insns per pair). */
    uzp1    v24.2d, v16.2d, v17.2d
    uzp2    v0.2d,  v16.2d, v17.2d
    eor     v24.16b, v24.16b, v0.16b        /* rx0, rx1 */
    uzp1    v25.2d, v18.2d, v19.2d
    uzp2    v1.2d,  v18.2d, v19.2d
    eor     v25.16b, v25.16b, v1.16b        /* rx2, rx3 */
    uzp1    v26.2d, v20.2d, v21.2d
    uzp2    v2.2d,  v20.2d, v21.2d
    eor     v26.16b, v26.16b, v2.16b        /* rx4, rx5 */
    uzp1    v27.2d, v22.2d, v23.2d
    uzp2    v3.2d,  v22.2d, v23.2d
    eor     v27.16b, v27.16b, v3.16b        /* rx6, rx7 */

    /* x4 = v + cnt (walks backward by 128 bytes per iteration). */
    add     x4, x1, x2, lsl #4

.balign 16
.La64_horner_loop8:
    sub     x4, x4, #128
    sub     x2, x2, #8

    /* Pair (0, 1): initialize accumulators v0..v5 directly. */
    ldp     q6, q7, [x4]
    uzp1    v8.2d, v6.2d, v7.2d
    uzp2    v9.2d, v6.2d, v7.2d
    pmull   v0.1q, v6.1d, v16.1d            /* slo0 */
    pmull   v3.1q, v7.1d, v17.1d            /* slo1 */
    eor     v8.16b, v8.16b, v9.16b
    pmull2  v1.1q, v6.2d, v16.2d            /* shi0 */
    pmull2  v4.1q, v7.2d, v17.2d            /* shi1 */
    pmull   v2.1q, v8.1d, v24.1d            /* smid0 */
    pmull2  v5.1q, v8.2d, v24.2d            /* smid1 */

    /* Pair (2, 3) */
    ldp     q6, q7, [x4, #32]
    uzp1    v8.2d, v6.2d, v7.2d
    uzp2    v9.2d, v6.2d, v7.2d
    pmull   v10.1q, v6.1d, v18.1d
    pmull   v11.1q, v7.1d, v19.1d
    eor     v8.16b, v8.16b, v9.16b
    pmull2  v12.1q, v6.2d, v18.2d
    pmull2  v13.1q, v7.2d, v19.2d
    pmull   v14.1q, v8.1d, v25.1d
    pmull2  v15.1q, v8.2d, v25.2d
    ldp     q6, q7, [x4, #64]               /* early load Pair (4, 5) */
    eor     v0.16b, v0.16b, v10.16b
    eor     v3.16b, v3.16b, v11.16b
    eor     v1.16b, v1.16b, v12.16b
    eor     v4.16b, v4.16b, v13.16b
    eor     v2.16b, v2.16b, v14.16b
    eor     v5.16b, v5.16b, v15.16b

    /* Pair (4, 5) */
    uzp1    v8.2d, v6.2d, v7.2d
    uzp2    v9.2d, v6.2d, v7.2d
    pmull   v10.1q, v6.1d, v20.1d
    pmull   v11.1q, v7.1d, v21.1d
    eor     v8.16b, v8.16b, v9.16b
    pmull2  v12.1q, v6.2d, v20.2d
    pmull2  v13.1q, v7.2d, v21.2d
    pmull   v14.1q, v8.1d, v26.1d
    pmull2  v15.1q, v8.2d, v26.2d
    ldp     q6, q7, [x4, #96]               /* early load Pair (6, 7) */
    eor     v0.16b, v0.16b, v10.16b
    eor     v3.16b, v3.16b, v11.16b
    eor     v1.16b, v1.16b, v12.16b
    eor     v4.16b, v4.16b, v13.16b
    eor     v2.16b, v2.16b, v14.16b
    eor     v5.16b, v5.16b, v15.16b

    /* Pair (6, 7): absorb acc (v30) into element 7 last. */
    eor     v7.16b, v7.16b, v30.16b
    uzp1    v8.2d, v6.2d, v7.2d
    uzp2    v9.2d, v6.2d, v7.2d
    pmull   v10.1q, v6.1d, v22.1d
    pmull   v11.1q, v7.1d, v23.1d
    eor     v8.16b, v8.16b, v9.16b
    pmull2  v12.1q, v6.2d, v22.2d
    pmull2  v13.1q, v7.2d, v23.2d
    pmull   v14.1q, v8.1d, v27.1d
    pmull2  v15.1q, v8.2d, v27.2d
    eor     v0.16b, v0.16b, v10.16b
    eor     v3.16b, v3.16b, v11.16b
    eor     v1.16b, v1.16b, v12.16b
    eor     v4.16b, v4.16b, v13.16b
    eor     v2.16b, v2.16b, v14.16b
    eor     v5.16b, v5.16b, v15.16b

    /* Merge dual accumulators and reduce 256 -> 128 into v30. */
    eor     v0.16b, v0.16b, v3.16b          /* slo */
    eor     v1.16b, v1.16b, v4.16b          /* shi */
    eor     v2.16b, v2.16b, v5.16b          /* smid_raw */
    eor     v6.16b, v0.16b, v1.16b
    eor     v2.16b, v2.16b, v6.16b          /* smid */
    ext     v7.16b, v29.16b, v2.16b, #8
    ext     v2.16b, v2.16b, v29.16b, #8
    eor     v0.16b, v0.16b, v7.16b          /* sL */
    eor     v1.16b, v1.16b, v2.16b          /* sH */
    pmull2  v6.1q, v1.2d, v28.2d            /* t1 = sH.hi * 0x87 */
    ext     v7.16b, v29.16b, v6.16b, #8
    ext     v6.16b, v6.16b, v29.16b, #8
    eor     v0.16b, v0.16b, v7.16b          /* L1 */
    eor     v1.16b, v1.16b, v6.16b          /* H1 */
    pmull   v6.1q, v1.1d, v28.1d            /* H1.lo * 0x87 */
    eor     v30.16b, v0.16b, v6.16b         /* new acc */

    cmp     x2, #8
    b.hs    .La64_horner_loop8

    /* Restore callee-saved d8..d15 before tail / return. */
    ldp     d10, d11, [sp, #16]
    ldp     d12, d13, [sp, #32]
    ldp     d14, d15, [sp, #48]
    ldp     d8,  d9,  [sp], #64
    .cfi_def_cfa_offset 0

.La64_horner_tail1_nosave:
    cbz     x2, .La64_horner_store_nosave
.La64_horner_tail1_loop:
    sub     x2, x2, #1
    ldr     q0, [x1, x2, lsl #4]
    eor     v0.16b, v0.16b, v30.16b
    GF128_MUL_A64 v30, v0, v16, v28, v29, v1, v2, v3, v4
    cbnz    x2, .La64_horner_tail1_loop

.La64_horner_store_nosave:
    str     q30, [x0]
    ret
    .cfi_endproc
.size tpc_f128_horner_pmull_asm, .-tpc_f128_horner_pmull_asm

/* =========================================================================
 * void tpc_f128_mul_batch_pmull_asm(tpc_gf_t *out, const tpc_gf_t *a,
 *                                   const tpc_gf_t *b, size_t n)
 *   x0 = out, x1 = a, x2 = b, x3 = n
 *
 * 2x unrolled with ldp/stp, paired uzp1+uzp2+eor, interleaved pmull/pmull2,
 * using caller-saved v0..v7 and v16..v31 (zero callee-saved spills).
 * =========================================================================
 */
.balign 16
.globl tpc_f128_mul_batch_pmull_asm
.type tpc_f128_mul_batch_pmull_asm, %function
tpc_f128_mul_batch_pmull_asm:
    .cfi_startproc
    cbz     x3, .La64_mulb_done
    mov     x9, #0x87
    dup     v28.2d, x9
    movi    v29.16b, #0

    cmp     x3, #2
    b.lo    .La64_mulb_tail1

.balign 16
.La64_mulb_loop2:
    ldp     q0, q1, [x1], #32               /* a0, a1 */
    ldp     q2, q3, [x2], #32               /* b0, b1 */

    uzp1    v4.2d,  v0.2d, v1.2d
    uzp2    v5.2d,  v0.2d, v1.2d
    uzp1    v6.2d,  v2.2d, v3.2d
    uzp2    v7.2d,  v2.2d, v3.2d

    pmull   v16.1q, v0.1d, v2.1d            /* lo0 */
    pmull   v17.1q, v1.1d, v3.1d            /* lo1 */
    pmull2  v18.1q, v0.2d, v2.2d            /* hi0 */
    pmull2  v19.1q, v1.2d, v3.2d            /* hi1 */

    eor     v4.16b, v4.16b, v5.16b          /* (ax0, ax1) */
    eor     v6.16b, v6.16b, v7.16b          /* (bx0, bx1) */

    pmull   v20.1q, v4.1d, v6.1d            /* ax0*bx0 */
    pmull2  v21.1q, v4.2d, v6.2d            /* ax1*bx1 */

    eor     v22.16b, v16.16b, v18.16b
    eor     v23.16b, v17.16b, v19.16b
    eor     v20.16b, v20.16b, v22.16b       /* mid0 */
    eor     v21.16b, v21.16b, v23.16b       /* mid1 */

    ext     v22.16b, v29.16b, v20.16b, #8
    ext     v23.16b, v29.16b, v21.16b, #8
    ext     v20.16b, v20.16b, v29.16b, #8
    ext     v21.16b, v21.16b, v29.16b, #8
    eor     v16.16b, v16.16b, v22.16b       /* L0 */
    eor     v17.16b, v17.16b, v23.16b       /* L1 */
    eor     v18.16b, v18.16b, v20.16b       /* H0 */
    eor     v19.16b, v19.16b, v21.16b       /* H1 */

    pmull2  v20.1q, v18.2d, v28.2d          /* t1_0 */
    pmull2  v21.1q, v19.2d, v28.2d          /* t1_1 */

    ext     v22.16b, v29.16b, v20.16b, #8
    ext     v23.16b, v29.16b, v21.16b, #8
    ext     v20.16b, v20.16b, v29.16b, #8
    ext     v21.16b, v21.16b, v29.16b, #8
    eor     v16.16b, v16.16b, v22.16b       /* L1_0 */
    eor     v17.16b, v17.16b, v23.16b       /* L1_1 */
    eor     v18.16b, v18.16b, v20.16b       /* H1_0 */
    eor     v19.16b, v19.16b, v21.16b       /* H1_1 */

    pmull   v20.1q, v18.1d, v28.1d
    pmull   v21.1q, v19.1d, v28.1d
    eor     v16.16b, v16.16b, v20.16b
    eor     v17.16b, v17.16b, v21.16b

    stp     q16, q17, [x0], #32
    sub     x3, x3, #2
    cmp     x3, #2
    b.hs    .La64_mulb_loop2

.La64_mulb_tail1:
    cbz     x3, .La64_mulb_done
    ldr     q0, [x1]
    ldr     q1, [x2]
    GF128_MUL_A64 v2, v0, v1, v28, v29, v3, v4, v5, v6
    str     q2, [x0]

.La64_mulb_done:
    ret
    .cfi_endproc
.size tpc_f128_mul_batch_pmull_asm, .-tpc_f128_mul_batch_pmull_asm

/* =========================================================================
 * void tpc_f128_mul_add_batch_pmull_asm(tpc_gf_t *out, const tpc_gf_t *a,
 *                                       const tpc_gf_t *b, const tpc_gf_t *c,
 *                                       const tpc_gf_t *d, size_t n)
 *   x0 = out, x1 = a, x2 = b, x3 = c, x4 = d, x5 = n
 *
 * Processes 1 element per iteration with paired uzp1+uzp2+eor across
 * (a, c) and (b, d), interleaving all 6 Karatsuba pmull/pmull2 ops.
 * Zero callee-saved register spills.
 * =========================================================================
 */
.balign 16
.globl tpc_f128_mul_add_batch_pmull_asm
.type tpc_f128_mul_add_batch_pmull_asm, %function
tpc_f128_mul_add_batch_pmull_asm:
    .cfi_startproc
    cbz     x5, .La64_madb_done
    mov     x9, #0x87
    dup     v28.2d, x9
    movi    v29.16b, #0

.balign 16
.La64_madb_loop:
    ldr     q0, [x1], #16                   /* a */
    ldr     q1, [x2], #16                   /* b */
    ldr     q2, [x3], #16                   /* c */
    ldr     q3, [x4], #16                   /* d */

    uzp1    v4.2d,  v0.2d, v2.2d
    uzp2    v5.2d,  v0.2d, v2.2d
    uzp1    v6.2d,  v1.2d, v3.2d
    uzp2    v7.2d,  v1.2d, v3.2d

    pmull   v16.1q, v0.1d, v1.1d            /* a.lo * b.lo */
    pmull   v17.1q, v2.1d, v3.1d            /* c.lo * d.lo */
    pmull2  v18.1q, v0.2d, v1.2d            /* a.hi * b.hi */
    pmull2  v19.1q, v2.2d, v3.2d            /* c.hi * d.hi */

    eor     v4.16b, v4.16b, v5.16b          /* (ax, cx) */
    eor     v6.16b, v6.16b, v7.16b          /* (bx, dx) */

    pmull   v20.1q, v4.1d, v6.1d            /* ax * bx */
    pmull2  v21.1q, v4.2d, v6.2d            /* cx * dx */

    eor     v16.16b, v16.16b, v17.16b       /* lo */
    eor     v18.16b, v18.16b, v19.16b       /* hi */
    eor     v20.16b, v20.16b, v21.16b       /* mid_raw */
    eor     v22.16b, v16.16b, v18.16b
    eor     v20.16b, v20.16b, v22.16b       /* mid */

    ext     v22.16b, v29.16b, v20.16b, #8
    ext     v20.16b, v20.16b, v29.16b, #8
    eor     v16.16b, v16.16b, v22.16b       /* L */
    eor     v18.16b, v18.16b, v20.16b       /* H */

    pmull2  v20.1q, v18.2d, v28.2d          /* t1 */
    ext     v22.16b, v29.16b, v20.16b, #8
    ext     v20.16b, v20.16b, v29.16b, #8
    eor     v16.16b, v16.16b, v22.16b       /* L1 */
    eor     v18.16b, v18.16b, v20.16b       /* H1 */
    pmull   v20.1q, v18.1d, v28.1d
    eor     v16.16b, v16.16b, v20.16b

    str     q16, [x0], #16
    subs    x5, x5, #1
    b.ne    .La64_madb_loop

.La64_madb_done:
    ret
    .cfi_endproc
.size tpc_f128_mul_add_batch_pmull_asm, .-tpc_f128_mul_add_batch_pmull_asm

#endif /* TPC_USE_ASM && __aarch64__ && PMULL */

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
