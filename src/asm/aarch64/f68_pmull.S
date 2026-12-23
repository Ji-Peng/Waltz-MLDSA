/*
 * Hand-written AArch64 PMULL/PMULL2 assembly kernels for F68
 * (F_2[x] / (x^68 + x^9 + 1)) multiply-accumulate and table-gate row checks:
 *   - tpc_f68_mul_acc_batch_pmull_asm
 *   - tpc_f68_row_checks_dot_pmull_asm
 *
 * Schedule summary (32 NEON v-registers, zero accumulator spills):
 *   - Row-check dot product precomputes packed Karatsuba half-XOR pairs
 *     (cx[2k], cx[2k+1]) once into a 256-byte L1 stack buffer so each pair
 *     of columns loads both half-XORs with a single `ldr q`.
 *   - All 6 row accumulators (zlo, zhi, zsum, ylo, yhi, ysum) stay pinned
 *     in v16..v21, delta in v22, mask68 in v23, zero in v24, one8 in v25.
 *   - Each inner step processes 2 columns via ldp, paired uzp1+uzp2+eor
 *     for (scx0, scx1) and (sbx0, sbx1), and 12 interleaved pmull/pmull2
 *     instructions. Eliminates all accumulator spills and stack-copy loads.
 */

#if defined(TPC_USE_ASM) && defined(__aarch64__) && defined(__ARM_NEON) && \
    (defined(__ARM_FEATURE_CRYPTO) || defined(__ARM_FEATURE_AES))

.section .rodata
.balign 16
.Lf68_mask68_a64:
    .quad 0xFFFFFFFFFFFFFFFF
    .quad 0x000000000000000F

.text

/* Inline F68 reduction on AArch64 GP registers: inputs w0, w1, w2. */
.macro F68_REDUCE_A64 w0, w1, w2, tmp
    eor     \w1, \w1, \w2, lsl #5
    eor     \w1, \w1, \w2, lsr #4
    eor     \w0, \w0, \w2, lsl #60

    lsr     \tmp, \w1, #4
    and     \w1, \w1, #0xF
    eor     \w0, \w0, \tmp
    eor     \w0, \w0, \tmp, lsl #9
    eor     \w1, \w1, \tmp, lsr #55

    lsr     \tmp, \w1, #4
    and     \w1, \w1, #0xF
    eor     \w0, \w0, \tmp
    eor     \w0, \w0, \tmp, lsl #9
.endm

/*
 * Vectorized trunc68 on AArch64:
 *   dst = (((x >> 1) | ((x >> 64) << 63)) & mask68)
 * zero = v24, mask68 = v23. Clobbers tmp.
 */
.macro TRUNC68_A64 x, tmp
    ushr    \tmp\().2d, \x\().2d, #1
    ext     \x\().16b, \x\().16b, v24.16b, #8
    sli     \tmp\().2d, \x\().2d, #63
    and     \x\().16b, \tmp\().16b, v23.16b
.endm

/* =========================================================================
 * void tpc_f68_mul_acc_batch_pmull_asm(tpc_f68_acc_t *acc,
 *                                      const tpc_gf_t *a,
 *                                      const tpc_gf_t *b, size_t n)
 *   x0 = acc, x1 = a, x2 = b, x3 = n
 * =========================================================================
 */
.balign 16
.globl tpc_f68_mul_acc_batch_pmull_asm
.type tpc_f68_mul_acc_batch_pmull_asm, %function
tpc_f68_mul_acc_batch_pmull_asm:
    .cfi_startproc
    cbz     x3, .Lf68a_ret

    movi    v16.16b, #0                     /* slo0 */
    movi    v17.16b, #0                     /* shi0 */
    movi    v18.16b, #0                     /* ssum0 */
    movi    v19.16b, #0                     /* slo1 */
    movi    v20.16b, #0                     /* shi1 */
    movi    v21.16b, #0                     /* ssum1 */
    movi    v29.16b, #0                     /* zero */

    cmp     x3, #2
    b.lo    .Lf68a_tail1

.balign 16
.Lf68a_loop2:
    ldp     q0, q1, [x1], #32               /* a0, a1 */
    ldp     q2, q3, [x2], #32               /* b0, b1 */

    uzp1    v4.2d,  v0.2d, v1.2d
    uzp2    v5.2d,  v0.2d, v1.2d
    uzp1    v6.2d,  v2.2d, v3.2d
    uzp2    v7.2d,  v2.2d, v3.2d

    pmull   v22.1q, v0.1d, v2.1d
    pmull   v23.1q, v1.1d, v3.1d
    pmull2  v24.1q, v0.2d, v2.2d
    pmull2  v25.1q, v1.2d, v3.2d

    eor     v4.16b, v4.16b, v5.16b          /* (ax0, ax1) */
    eor     v6.16b, v6.16b, v7.16b          /* (bx0, bx1) */

    pmull   v26.1q, v4.1d, v6.1d
    pmull2  v27.1q, v4.2d, v6.2d

    eor     v16.16b, v16.16b, v22.16b
    eor     v19.16b, v19.16b, v23.16b
    eor     v17.16b, v17.16b, v24.16b
    eor     v20.16b, v20.16b, v25.16b
    eor     v18.16b, v18.16b, v26.16b
    eor     v21.16b, v21.16b, v27.16b

    sub     x3, x3, #2
    cmp     x3, #2
    b.hs    .Lf68a_loop2

.Lf68a_tail1:
    eor     v16.16b, v16.16b, v19.16b
    eor     v17.16b, v17.16b, v20.16b
    eor     v18.16b, v18.16b, v21.16b
    cbz     x3, .Lf68a_finish

    ldr     q0, [x1]
    ldr     q2, [x2]
    ext     v4.16b, v0.16b, v0.16b, #8
    ext     v6.16b, v2.16b, v2.16b, #8
    pmull   v22.1q, v0.1d, v2.1d
    pmull2  v24.1q, v0.2d, v2.2d
    eor     v4.16b, v4.16b, v0.16b
    eor     v6.16b, v6.16b, v2.16b
    pmull   v26.1q, v4.1d, v6.1d
    eor     v16.16b, v16.16b, v22.16b
    eor     v17.16b, v17.16b, v24.16b
    eor     v18.16b, v18.16b, v26.16b

.Lf68a_finish:
    eor     v0.16b, v16.16b, v17.16b
    eor     v18.16b, v18.16b, v0.16b        /* smid */
    ext     v1.16b, v29.16b, v18.16b, #8
    ext     v2.16b, v18.16b, v29.16b, #8
    eor     v16.16b, v16.16b, v1.16b        /* sL */
    eor     v17.16b, v17.16b, v2.16b        /* sH */
    ldp     x4, x5, [x0]
    ldr     x6, [x0, #16]
    umov    x7, v16.d[0]
    umov    x8, v16.d[1]
    umov    x9, v17.d[0]
    eor     x4, x4, x7
    eor     x5, x5, x8
    eor     x6, x6, x9
    stp     x4, x5, [x0]
    str     x6, [x0, #16]

.Lf68a_ret:
    ret
    .cfi_endproc
.size tpc_f68_mul_acc_batch_pmull_asm, .-tpc_f68_mul_acc_batch_pmull_asm

/* =========================================================================
 * void tpc_f68_row_checks_dot_pmull_asm(const tpc_f68_row_dot_args_t *args)
 *   x0 = args:
 *     0: delta, 8: chi, 16: sc, 24: bits, 32: macs, 40: keys,
 *     48: S, 56: Y, 64: qpad, 72: M, 80: l (multiple of 2, <= 32)
 * =========================================================================
 */
.balign 16
.globl tpc_f68_row_checks_dot_pmull_asm
.type tpc_f68_row_checks_dot_pmull_asm, %function
tpc_f68_row_checks_dot_pmull_asm:
    .cfi_startproc
    /* Save x19..x24 and d8..d15; allocate 256 bytes for packed cx pairs. */
    stp     x19, x20, [sp, #-112]!
    .cfi_def_cfa_offset 112
    .cfi_offset x19, -112
    .cfi_offset x20, -104
    stp     x21, x22, [sp, #16]
    .cfi_offset x21, -96
    .cfi_offset x22, -88
    stp     x23, x24, [sp, #32]
    .cfi_offset x23, -80
    .cfi_offset x24, -72
    stp     d8,  d9,  [sp, #48]
    .cfi_offset d8,  -64
    .cfi_offset d9,  -56
    stp     d10, d11, [sp, #64]
    .cfi_offset d10, -48
    .cfi_offset d11, -40
    stp     d12, d13, [sp, #80]
    .cfi_offset d12, -32
    .cfi_offset d13, -24
    stp     d14, d15, [sp, #96]
    .cfi_offset d14, -16
    .cfi_offset d15, -8
    sub     sp, sp, #256
    .cfi_def_cfa_offset 368

    ldr     x19, [x0, #72]                  /* x19 = M */
    cbz     x19, .Lrda_done

    ldr     x1,  [x0, #0]                   /* delta ptr */
    ldr     q22, [x1]                       /* v22 = delta */
    adrp    x1,  .Lf68_mask68_a64
    add     x1,  x1, :lo12:.Lf68_mask68_a64
    ldr     q23, [x1]                       /* v23 = mask68 */
    movi    v24.16b, #0                     /* v24 = zero */
    movi    v25.8b,  #1                     /* v25 = one8 */

    ldr     x20, [x0, #8]                   /* x20 = chi */
    ldr     x21, [x0, #16]                  /* x21 = sc */
    ldr     x22, [x0, #24]                  /* x22 = bits */
    ldr     x23, [x0, #32]                  /* x23 = macs */
    ldr     x24, [x0, #40]                  /* x24 = keys */
    ldr     x10, [x0, #48]                  /* x10 = S */
    ldr     x11, [x0, #56]                  /* x11 = Y */
    ldr     x12, [x0, #64]                  /* x12 = qpad */
    ldr     w13, [x0, #80]                  /* w13 = l (even, <= 32) */

    /* Precompute packed cx pairs (cx[2k], cx[2k+1]) onto [sp + 16*k]. */
    mov     x1, x20
    mov     x2, sp
    lsr     w3, w13, #1                     /* n_pairs = l / 2 */
.Lrda_cx_loop:
    ldp     q0, q1, [x1], #32
    uzp1    v2.2d, v0.2d, v1.2d
    uzp2    v3.2d, v0.2d, v1.2d
    eor     v2.16b, v2.16b, v3.16b
    str     q2, [x2], #16
    subs    w3, w3, #1
    b.ne    .Lrda_cx_loop

.balign 16
.Lrda_row_loop:
    movi    v16.16b, #0                     /* zlo */
    movi    v17.16b, #0                     /* zhi */
    movi    v18.16b, #0                     /* zsum */
    movi    v19.16b, #0                     /* ylo */
    movi    v20.16b, #0                     /* yhi */
    movi    v21.16b, #0                     /* ysum */

    mov     x1, x20                         /* chi ptr */
    mov     x2, sp                          /* cx_pairs ptr */
    lsr     w3, w13, #1                     /* pairs remaining */

.balign 16
.Lrda_pair_loop:
    /* Load 2 columns of bits, sc, mac, key, chi, and packed cx pair. */
    ldrb    w4, [x22], #1
    ldrb    w5, [x22], #1
    ldp     q0, q1, [x21], #32              /* sc0, sc1 */
    ldp     q2, q3, [x23], #32              /* m0, m1 */
    ldp     q4, q5, [x24], #32              /* k0, k1 */
    and     w4, w4, #1
    and     w5, w5, #1
    neg     x4, x4                          /* 0 or -1 */
    neg     x5, x5
    dup     v6.2d, x4
    dup     v7.2d, x5

    eor     v2.16b, v2.16b, v4.16b          /* mk0 */
    eor     v3.16b, v3.16b, v5.16b          /* mk1 */
    and     v6.16b, v6.16b, v22.16b         /* bm0 & delta */
    and     v7.16b, v7.16b, v22.16b         /* bm1 & delta */
    eor     v2.16b, v2.16b, v6.16b          /* sigma0 */
    eor     v3.16b, v3.16b, v7.16b          /* sigma1 */

    /* trunc68 for sc0, sc1, sigma0, sigma1. */
    TRUNC68_A64 v0, v4
    TRUNC68_A64 v1, v5
    TRUNC68_A64 v2, v6
    TRUNC68_A64 v3, v7

    /* Paired Karatsuba half-XORs: v4=(scx0,scx1), v6=(sbx0,sbx1). */
    uzp1    v4.2d, v0.2d, v1.2d
    uzp2    v5.2d, v0.2d, v1.2d
    uzp1    v6.2d, v2.2d, v3.2d
    uzp2    v7.2d, v2.2d, v3.2d
    ldp     q8, q9, [x1], #32               /* cv0, cv1 */
    ldr     q10, [x2], #16                  /* (cx0, cx1) */
    eor     v4.16b, v4.16b, v5.16b
    eor     v6.16b, v6.16b, v7.16b

    /* 12 interleaved pmull/pmull2 ops across sc0/1 and sb0/1. */
    pmull   v11.1q, v8.1d,  v0.1d
    pmull   v12.1q, v9.1d,  v1.1d
    pmull   v13.1q, v8.1d,  v2.1d
    pmull   v14.1q, v9.1d,  v3.1d
    eor     v11.16b, v11.16b, v12.16b
    eor     v13.16b, v13.16b, v14.16b
    eor     v16.16b, v16.16b, v11.16b       /* zlo */
    eor     v19.16b, v19.16b, v13.16b       /* ylo */

    pmull2  v11.1q, v8.2d,  v0.2d
    pmull2  v12.1q, v9.2d,  v1.2d
    pmull2  v13.1q, v8.2d,  v2.2d
    pmull2  v14.1q, v9.2d,  v3.2d
    eor     v11.16b, v11.16b, v12.16b
    eor     v13.16b, v13.16b, v14.16b
    eor     v17.16b, v17.16b, v11.16b       /* zhi */
    eor     v20.16b, v20.16b, v13.16b       /* yhi */

    pmull   v11.1q, v10.1d, v4.1d
    pmull2  v12.1q, v10.2d, v4.2d
    pmull   v13.1q, v10.1d, v6.1d
    pmull2  v14.1q, v10.2d, v6.2d
    eor     v11.16b, v11.16b, v12.16b
    eor     v13.16b, v13.16b, v14.16b
    eor     v18.16b, v18.16b, v11.16b       /* zsum */
    eor     v21.16b, v21.16b, v13.16b       /* ysum */

    subs    w3, w3, #1
    b.ne    .Lrda_pair_loop

    /* Karatsuba finish and F68 reduction for S and Y. */
    eor     v0.16b,  v16.16b, v17.16b
    eor     v1.16b,  v19.16b, v20.16b
    eor     v18.16b, v18.16b, v0.16b        /* zmid */
    eor     v21.16b, v21.16b, v1.16b        /* ymid */
    ext     v2.16b,  v24.16b, v18.16b, #8
    ext     v3.16b,  v24.16b, v21.16b, #8
    ext     v18.16b, v18.16b, v24.16b, #8
    ext     v21.16b, v21.16b, v24.16b, #8
    eor     v16.16b, v16.16b, v2.16b        /* zL */
    eor     v19.16b, v19.16b, v3.16b        /* yL */
    eor     v17.16b, v17.16b, v18.16b       /* zH */
    eor     v20.16b, v20.16b, v21.16b       /* yH */

    umov    x4, v16.d[0]
    umov    x5, v16.d[1]
    umov    x6, v17.d[0]
    F68_REDUCE_A64 x4, x5, x6, x7
    stp     x4, x5, [x10], #16              /* S[rho] */

    umov    x4, v19.d[0]
    umov    x5, v19.d[1]
    umov    x6, v20.d[0]
    F68_REDUCE_A64 x4, x5, x6, x7
    stp     x4, x5, [x11], #16              /* Y[rho] */
    ldp     x8, x9, [x12]
    eor     x8, x8, x4
    eor     x9, x9, x5
    stp     x8, x9, [x12], #16              /* qpad[rho] ^= Y[rho] */

    subs    x19, x19, #1
    b.ne    .Lrda_row_loop

.Lrda_done:
    add     sp, sp, #256
    .cfi_def_cfa_offset 112
    ldp     d14, d15, [sp, #96]
    ldp     d12, d13, [sp, #80]
    ldp     d10, d11, [sp, #64]
    ldp     d8,  d9,  [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #112
    .cfi_def_cfa_offset 0
    ret
    .cfi_endproc
.size tpc_f68_row_checks_dot_pmull_asm, .-tpc_f68_row_checks_dot_pmull_asm

#endif /* TPC_USE_ASM && __aarch64__ && PMULL */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
