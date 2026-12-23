/*
 * Hand-written x86-64 AVX-512 + VPCLMULQDQ assembly kernels for GF(2^128)
 * modulo x^128 + x^7 + x^2 + x + 1 (polynomial constant 0x87):
 *   - tpc_f128_horner_vpclmul_asm
 *   - tpc_f128_mul_batch_vpclmul_asm
 *   - tpc_f128_mul_add_batch_vpclmul_asm
 *
 * Schedule summary (4-lane 512-bit VPCLMULQDQ):
 *   - Each ZMM register holds 4 independent GF(2^128) elements.
 *   - Horner uses 32-element blocks (8 ZMM vectors rv[0..7] in zmm16..zmm23
 *     and their Karatsuba half-XORs rx[0..7] in zmm24..zmm31, zero stack
 *     spills). Powers r^1..r^32 are built by vectorized doubling (r^2,
 *     r^3..r^4 in YMM, then r^5..r^8, r^9..r^16, r^17..r^32 in ZMM).
 *   - In each 32-element iteration, elements 0..27 (7 ZMMs, 21 vpclmulqdq)
 *     have no dependency on the running accumulator `acc` and are issued
 *     first in interleaved pairs using vpternlogq ($0x96) for 3-input XOR
 *     accumulation, hiding the 5-cycle vpclmulqdq latency and the previous
 *     iteration's reduction latency. Element 31 (lane 3 of v7) absorbs `acc`
 *     last, right before the horizontal fold and 2-step XMM reduction.
 *   - Batch mul and mul_add unroll 2x (8 elements / 2 ZMMs per iteration),
 *     interleaving independent vpclmulqdq instructions from both ZMMs so
 *     every 5-cycle latency is hidden behind the sibling vector.
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__AVX512VL__) && defined(__VPCLMULQDQ__)

.section .rodata
.balign 16
.Lgf128_poly:
    .quad 0x87
    .quad 0x00

.text

/* -------------------------------------------------------------------------
 * Macros for Karatsuba GF(2^128) multiply & reduction on XMM / YMM / ZMM.
 * -------------------------------------------------------------------------
 */

/*
 * XMM multiply: dst = a * b mod (x^128 + x^7 + x^2 + x + 1).
 * poly_xmm holds (0x87, 0). Clobbers t0, t1, t2, t3.
 */
.macro GF128_MUL_XMM dst, a, b, poly, t0, t1, t2, t3
    vpsrldq     $8, \a, \t0
    vpsrldq     $8, \b, \t1
    vpclmulqdq  $0x00, \b, \a, \t2          /* lo = a.lo * b.lo */
    vpclmulqdq  $0x11, \b, \a, \t3          /* hi = a.hi * b.hi */
    vpxorq      \a, \t0, \t0                /* ax = a.lo ^ a.hi */
    vpxorq      \b, \t1, \t1                /* bx = b.lo ^ b.hi */
    vpclmulqdq  $0x00, \t1, \t0, \t0        /* ax * bx */
    vpternlogq  $0x96, \t2, \t3, \t0        /* mid = ax*bx ^ lo ^ hi */
    vpslldq     $8, \t0, \t1
    vpsrldq     $8, \t0, \t0
    vpxorq      \t1, \t2, \t2               /* L = lo ^ (mid << 64) */
    vpxorq      \t0, \t3, \t3               /* H = hi ^ (mid >> 64) */
    vpclmulqdq  $0x01, \poly, \t3, \t0      /* t1 = H.hi * 0x87 */
    vpslldq     $8, \t0, \t1
    vpsrldq     $8, \t0, \t0
    vpxorq      \t1, \t2, \t2               /* L1 = L ^ (t1 << 64) */
    vpxorq      \t0, \t3, \t3               /* H1 = H ^ (t1 >> 64) */
    vpclmulqdq  $0x00, \poly, \t3, \t0      /* H1.lo * 0x87 */
    vpxorq      \t0, \t2, \dst
.endm

/*
 * ZMM 4-lane multiply: dst = a * b (each 128-bit lane independently).
 * poly_zmm holds 4x(0x87, 0). Clobbers t0, t1, t2, t3.
 */
.macro GF128_MUL_ZMM dst, a, b, poly, t0, t1, t2, t3
    vpsrldq     $8, \a, \t0
    vpsrldq     $8, \b, \t1
    vpclmulqdq  $0x00, \b, \a, \t2
    vpclmulqdq  $0x11, \b, \a, \t3
    vpxorq      \a, \t0, \t0
    vpxorq      \b, \t1, \t1
    vpclmulqdq  $0x00, \t1, \t0, \t0
    vpternlogq  $0x96, \t2, \t3, \t0
    vpslldq     $8, \t0, \t1
    vpsrldq     $8, \t0, \t0
    vpxorq      \t1, \t2, \t2
    vpxorq      \t0, \t3, \t3
    vpclmulqdq  $0x01, \poly, \t3, \t0
    vpslldq     $8, \t0, \t1
    vpsrldq     $8, \t0, \t0
    vpxorq      \t1, \t2, \t2
    vpxorq      \t0, \t3, \t3
    vpclmulqdq  $0x00, \poly, \t3, \t0
    vpxorq      \t0, \t2, \dst
.endm

/*
 * Paired ZMM 4-lane multiply by a common broadcast scalar b (with bx = b ^ (b>>64)):
 *   dst0 = a0 * b, dst1 = a1 * b (8 elements in parallel).
 * Interleaves independent vpclmulqdq instructions across both lanes.
 */
.macro GF128_MUL2_BCAST_ZMM dst0, dst1, a0, a1, b, bx, poly, \
                            lo0, hi0, m0, lo1, hi1, m1, t0, t1
    vpsrldq     $8, \a0, \m0
    vpsrldq     $8, \a1, \m1
    vpclmulqdq  $0x00, \b, \a0, \lo0
    vpclmulqdq  $0x00, \b, \a1, \lo1
    vpclmulqdq  $0x11, \b, \a0, \hi0
    vpclmulqdq  $0x11, \b, \a1, \hi1
    vpxorq      \a0, \m0, \m0
    vpxorq      \a1, \m1, \m1
    vpclmulqdq  $0x00, \bx, \m0, \m0
    vpclmulqdq  $0x00, \bx, \m1, \m1
    vpternlogq  $0x96, \lo0, \hi0, \m0
    vpternlogq  $0x96, \lo1, \hi1, \m1
    vpslldq     $8, \m0, \t0
    vpslldq     $8, \m1, \t1
    vpsrldq     $8, \m0, \m0
    vpsrldq     $8, \m1, \m1
    vpxorq      \t0, \lo0, \lo0
    vpxorq      \t1, \lo1, \lo1
    vpxorq      \m0, \hi0, \hi0
    vpxorq      \m1, \hi1, \hi1
    vpclmulqdq  $0x01, \poly, \hi0, \m0
    vpclmulqdq  $0x01, \poly, \hi1, \m1
    vpslldq     $8, \m0, \t0
    vpslldq     $8, \m1, \t1
    vpsrldq     $8, \m0, \m0
    vpsrldq     $8, \m1, \m1
    vpxorq      \t0, \lo0, \lo0
    vpxorq      \t1, \lo1, \lo1
    vpxorq      \m0, \hi0, \hi0
    vpxorq      \m1, \hi1, \hi1
    vpclmulqdq  $0x00, \poly, \hi0, \m0
    vpclmulqdq  $0x00, \poly, \hi1, \m1
    vpxorq      \m0, \lo0, \dst0
    vpxorq      \m1, \lo1, \dst1
.endm

/*
 * Reduce 512-bit accumulated (zmm[slo], zmm[shi], zmm[smid]) horizontally
 * to a single reduced GF(2^128) value in acc_xmm.
 * slo, shi, smid, t0, t1 are numeric register indices (e.g., 0, 1, 2, 3, 4).
 */
.macro GF128_HORIZ_REDUCE_ZMM acc_xmm, slo, shi, smid, poly_xmm, t0, t1
    vpternlogq  $0x96, %zmm\slo, %zmm\shi, %zmm\smid
    vpslldq     $8, %zmm\smid, %zmm\t0
    vpsrldq     $8, %zmm\smid, %zmm\t1
    vpxorq      %zmm\t0, %zmm\slo, %zmm\slo
    vpxorq      %zmm\t1, %zmm\shi, %zmm\shi
    vextracti64x4 $1, %zmm\slo, %ymm\t0
    vextracti64x4 $1, %zmm\shi, %ymm\t1
    vpxor       %ymm\t0, %ymm\slo, %ymm\slo
    vpxor       %ymm\t1, %ymm\shi, %ymm\shi
    vextracti128 $1, %ymm\slo, %xmm\t0
    vextracti128 $1, %ymm\shi, %xmm\t1
    vpxor       %xmm\t0, %xmm\slo, %xmm\slo
    vpxor       %xmm\t1, %xmm\shi, %xmm\shi
    vpclmulqdq  $0x01, \poly_xmm, %xmm\shi, %xmm\t0
    vpslldq     $8, %xmm\t0, %xmm\t1
    vpsrldq     $8, %xmm\t0, %xmm\t0
    vpxor       %xmm\t1, %xmm\slo, %xmm\slo
    vpxor       %xmm\t0, %xmm\shi, %xmm\shi
    vpclmulqdq  $0x00, \poly_xmm, %xmm\shi, %xmm\t0
    vpxor       %xmm\t0, %xmm\slo, \acc_xmm
.endm

/* =========================================================================
 * void tpc_f128_horner_vpclmul_asm(tpc_gf_t *out, const tpc_gf_t *v,
 *                                  size_t cnt, const tpc_gf_t *r)
 *   rdi = out, rsi = v, rdx = cnt, rcx = r
 * =========================================================================
 */
.balign 32
.globl tpc_f128_horner_vpclmul_asm
.type tpc_f128_horner_vpclmul_asm, @function
tpc_f128_horner_vpclmul_asm:
    .cfi_startproc
    vpxor       %xmm14, %xmm14, %xmm14      /* acc = 0 */
    testq       %rdx, %rdx
    jz          .Lhorner_store

    vbroadcasti32x4 .Lgf128_poly(%rip), %zmm15
    vmovdqu64   (%rcx), %xmm16              /* xmm16 = r^1 */
    cmpq        $4, %rdx
    jb          .Lhorner_tail1_loop

    /*
     * Build rv[0] = (r^1, r^2, r^3, r^4) in zmm16:
     *   1. r^2 = r * r in xmm1
     *   2. (r^1, r^2) * (r^2, r^2) -> (r^3, r^4) in ymm2
     *   3. zmm16 = insert(ymm(r^1, r^2), ymm(r^3, r^4))
     */
    GF128_MUL_XMM %xmm1, %xmm16, %xmm16, %xmm15, %xmm2, %xmm3, %xmm4, %xmm5
    vinserti32x4 $1, %xmm1, %ymm16, %ymm0   /* (r^1, r^2) */
    vinserti128 $1, %xmm1, %ymm1, %ymm1     /* (r^2, r^2) */
    vpsrldq     $8, %ymm0, %ymm2
    vpsrldq     $8, %ymm1, %ymm3
    vpclmulqdq  $0x00, %ymm1, %ymm0, %ymm4
    vpclmulqdq  $0x11, %ymm1, %ymm0, %ymm5
    vpxor       %ymm0, %ymm2, %ymm2
    vpxor       %ymm1, %ymm3, %ymm3
    vpclmulqdq  $0x00, %ymm3, %ymm2, %ymm2
    vpternlogq  $0x96, %ymm4, %ymm5, %ymm2
    vpslldq     $8, %ymm2, %ymm3
    vpsrldq     $8, %ymm2, %ymm2
    vpxor       %ymm3, %ymm4, %ymm4
    vpxor       %ymm2, %ymm5, %ymm5
    vpclmulqdq  $0x01, %ymm15, %ymm5, %ymm2
    vpslldq     $8, %ymm2, %ymm3
    vpsrldq     $8, %ymm2, %ymm2
    vpxor       %ymm3, %ymm4, %ymm4
    vpxor       %ymm2, %ymm5, %ymm5
    vpclmulqdq  $0x00, %ymm15, %ymm5, %ymm2
    vpxor       %ymm2, %ymm4, %ymm4         /* (r^3, r^4) */
    vinserti64x4 $1, %ymm4, %zmm0, %zmm16   /* rv[0] = (r^1..r^4) */
    vpsrldq     $8, %zmm16, %zmm24
    vpxorq      %zmm16, %zmm24, %zmm24      /* rx[0] */

    cmpq        $16, %rdx
    jb          .Lhorner_tail4_loop

    /* Build rv[1] = rv[0] * r^4 in zmm17. */
    vshufi32x4  $0xff, %zmm16, %zmm16, %zmm1 /* broadcast r^4 */
    GF128_MUL_ZMM %zmm17, %zmm16, %zmm1, %zmm15, %zmm2, %zmm3, %zmm4, %zmm5

    /* Build rv[2..3] = rv[0..1] * r^8 in zmm18..zmm19 (2x interleaved). */
    vshufi32x4  $0xff, %zmm17, %zmm17, %zmm1 /* broadcast r^8 */
    vpsrldq     $8, %zmm1, %zmm2
    vpxorq      %zmm1, %zmm2, %zmm2          /* bx(r^8) */
    GF128_MUL2_BCAST_ZMM %zmm18, %zmm19, %zmm16, %zmm17, %zmm1, %zmm2, %zmm15, \
                         %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm8, %zmm9, %zmm10

    vpsrldq     $8, %zmm17, %zmm25
    vpsrldq     $8, %zmm18, %zmm26
    vpsrldq     $8, %zmm19, %zmm27
    vpxorq      %zmm17, %zmm25, %zmm25      /* rx[1] */
    vpxorq      %zmm18, %zmm26, %zmm26      /* rx[2] */
    vpxorq      %zmm19, %zmm27, %zmm27      /* rx[3] */

    cmpq        $32, %rdx
    jb          .Lhorner_block16

    /* Build rv[4..7] = rv[0..3] * r^16 in zmm20..zmm23 (2 pairs interleaved). */
    vshufi32x4  $0xff, %zmm19, %zmm19, %zmm1 /* broadcast r^16 */
    vpsrldq     $8, %zmm1, %zmm2
    vpxorq      %zmm1, %zmm2, %zmm2          /* bx(r^16) */
    GF128_MUL2_BCAST_ZMM %zmm20, %zmm21, %zmm16, %zmm17, %zmm1, %zmm2, %zmm15, \
                         %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm8, %zmm9, %zmm10
    GF128_MUL2_BCAST_ZMM %zmm22, %zmm23, %zmm18, %zmm19, %zmm1, %zmm2, %zmm15, \
                         %zmm3, %zmm4, %zmm5, %zmm6, %zmm7, %zmm8, %zmm9, %zmm10

    vpsrldq     $8, %zmm20, %zmm28
    vpsrldq     $8, %zmm21, %zmm29
    vpsrldq     $8, %zmm22, %zmm30
    vpsrldq     $8, %zmm23, %zmm31
    vpxorq      %zmm20, %zmm28, %zmm28      /* rx[4] */
    vpxorq      %zmm21, %zmm29, %zmm29      /* rx[5] */
    vpxorq      %zmm22, %zmm30, %zmm30      /* rx[6] */
    vpxorq      %zmm23, %zmm31, %zmm31      /* rx[7] */

    /*
     * Main 32-element loop: pointer r8 walks backward by 512 bytes per iter.
     * rv[0..7] = zmm16..zmm23, rx[0..7] = zmm24..zmm31, poly = zmm15, acc = xmm14.
     * Accumulators: zmm0 = slo, zmm1 = shi, zmm2 = smid.
     */
    movq        %rdx, %rax
    shlq        $4, %rax
    leaq        (%rsi,%rax), %r8            /* r8 = v + cnt */

.balign 32
.Lhorner_loop32:
    subq        $512, %r8
    subq        $32, %rdx

    /* Pair (v0, v1): initialize slo=zmm0, shi=zmm1, smid=zmm2 directly. */
    vmovdqu64   0(%r8), %zmm3
    vmovdqu64   64(%r8), %zmm4
    vpsrldq     $8, %zmm3, %zmm5
    vpsrldq     $8, %zmm4, %zmm6
    vpclmulqdq  $0x00, %zmm16, %zmm3, %zmm0
    vpclmulqdq  $0x00, %zmm17, %zmm4, %zmm7
    vpclmulqdq  $0x11, %zmm16, %zmm3, %zmm1
    vpclmulqdq  $0x11, %zmm17, %zmm4, %zmm8
    vpxorq      %zmm3, %zmm5, %zmm5
    vpxorq      %zmm4, %zmm6, %zmm6
    vpclmulqdq  $0x00, %zmm24, %zmm5, %zmm2
    vpclmulqdq  $0x00, %zmm25, %zmm6, %zmm9

    /* Preload (v2, v3) while merging (v0, v1). */
    vmovdqu64   128(%r8), %zmm3
    vmovdqu64   192(%r8), %zmm4
    vpxorq      %zmm7, %zmm0, %zmm0
    vpxorq      %zmm8, %zmm1, %zmm1
    vpxorq      %zmm9, %zmm2, %zmm2

    /* Pair (v2, v3): accumulate via vpternlogq $0x96 (3-input XOR). */
    vpsrldq     $8, %zmm3, %zmm5
    vpsrldq     $8, %zmm4, %zmm6
    vpclmulqdq  $0x00, %zmm18, %zmm3, %zmm7
    vpclmulqdq  $0x00, %zmm19, %zmm4, %zmm8
    vpclmulqdq  $0x11, %zmm18, %zmm3, %zmm9
    vpclmulqdq  $0x11, %zmm19, %zmm4, %zmm10
    vpxorq      %zmm3, %zmm5, %zmm5
    vpxorq      %zmm4, %zmm6, %zmm6
    vpclmulqdq  $0x00, %zmm26, %zmm5, %zmm11
    vpclmulqdq  $0x00, %zmm27, %zmm6, %zmm12

    vmovdqu64   256(%r8), %zmm3
    vmovdqu64   320(%r8), %zmm4
    vpternlogq  $0x96, %zmm7, %zmm8, %zmm0
    vpternlogq  $0x96, %zmm9, %zmm10, %zmm1
    vpternlogq  $0x96, %zmm11, %zmm12, %zmm2

    /* Pair (v4, v5) */
    vpsrldq     $8, %zmm3, %zmm5
    vpsrldq     $8, %zmm4, %zmm6
    vpclmulqdq  $0x00, %zmm20, %zmm3, %zmm7
    vpclmulqdq  $0x00, %zmm21, %zmm4, %zmm8
    vpclmulqdq  $0x11, %zmm20, %zmm3, %zmm9
    vpclmulqdq  $0x11, %zmm21, %zmm4, %zmm10
    vpxorq      %zmm3, %zmm5, %zmm5
    vpxorq      %zmm4, %zmm6, %zmm6
    vpclmulqdq  $0x00, %zmm28, %zmm5, %zmm11
    vpclmulqdq  $0x00, %zmm29, %zmm6, %zmm12

    /*
     * Load v6 and v7; prepare acc in lane 3 of zmm13 (zero in lanes 0..2).
     * By now 18 vpclmulqdq ops have issued, so xmm14 from the previous
     * iteration's reduction is long ready.
     */
    vmovdqu64   384(%r8), %zmm3
    vmovdqu64   448(%r8), %zmm4
    vpxorq      %zmm13, %zmm13, %zmm13
    vinserti32x4 $3, %xmm14, %zmm13, %zmm13
    vpternlogq  $0x96, %zmm7, %zmm8, %zmm0
    vpternlogq  $0x96, %zmm9, %zmm10, %zmm1
    vpternlogq  $0x96, %zmm11, %zmm12, %zmm2

    /* Pair (v6, v7 ^ acc_top) */
    vpxorq      %zmm13, %zmm4, %zmm4
    vpsrldq     $8, %zmm3, %zmm5
    vpsrldq     $8, %zmm4, %zmm6
    vpclmulqdq  $0x00, %zmm22, %zmm3, %zmm7
    vpclmulqdq  $0x00, %zmm23, %zmm4, %zmm8
    vpclmulqdq  $0x11, %zmm22, %zmm3, %zmm9
    vpclmulqdq  $0x11, %zmm23, %zmm4, %zmm10
    vpxorq      %zmm3, %zmm5, %zmm5
    vpxorq      %zmm4, %zmm6, %zmm6
    vpclmulqdq  $0x00, %zmm30, %zmm5, %zmm11
    vpclmulqdq  $0x00, %zmm31, %zmm6, %zmm12
    vpternlogq  $0x96, %zmm7, %zmm8, %zmm0
    vpternlogq  $0x96, %zmm9, %zmm10, %zmm1
    vpternlogq  $0x96, %zmm11, %zmm12, %zmm2

    /* Karatsuba combine, horizontal fold 512 -> 128, and XMM reduction. */
    GF128_HORIZ_REDUCE_ZMM %xmm14, 0, 1, 2, %xmm15, 3, 4

    cmpq        $32, %rdx
    jae         .Lhorner_loop32

    /* Check remaining 16-element tail. */
    cmpq        $16, %rdx
    jb          .Lhorner_tail4_check

.Lhorner_block16:
    subq        $16, %rdx
    movq        %rdx, %rax
    shlq        $4, %rax
    leaq        (%rsi,%rax), %r8

    vmovdqu64   0(%r8), %zmm3
    vmovdqu64   64(%r8), %zmm4
    vpsrldq     $8, %zmm3, %zmm5
    vpsrldq     $8, %zmm4, %zmm6
    vpclmulqdq  $0x00, %zmm16, %zmm3, %zmm0
    vpclmulqdq  $0x00, %zmm17, %zmm4, %zmm7
    vpclmulqdq  $0x11, %zmm16, %zmm3, %zmm1
    vpclmulqdq  $0x11, %zmm17, %zmm4, %zmm8
    vpxorq      %zmm3, %zmm5, %zmm5
    vpxorq      %zmm4, %zmm6, %zmm6
    vpclmulqdq  $0x00, %zmm24, %zmm5, %zmm2
    vpclmulqdq  $0x00, %zmm25, %zmm6, %zmm9

    vmovdqu64   128(%r8), %zmm3
    vmovdqu64   192(%r8), %zmm4
    vpxorq      %zmm13, %zmm13, %zmm13
    vinserti32x4 $3, %xmm14, %zmm13, %zmm13
    vpxorq      %zmm7, %zmm0, %zmm0
    vpxorq      %zmm8, %zmm1, %zmm1
    vpxorq      %zmm9, %zmm2, %zmm2

    vpxorq      %zmm13, %zmm4, %zmm4
    vpsrldq     $8, %zmm3, %zmm5
    vpsrldq     $8, %zmm4, %zmm6
    vpclmulqdq  $0x00, %zmm18, %zmm3, %zmm7
    vpclmulqdq  $0x00, %zmm19, %zmm4, %zmm8
    vpclmulqdq  $0x11, %zmm18, %zmm3, %zmm9
    vpclmulqdq  $0x11, %zmm19, %zmm4, %zmm10
    vpxorq      %zmm3, %zmm5, %zmm5
    vpxorq      %zmm4, %zmm6, %zmm6
    vpclmulqdq  $0x00, %zmm26, %zmm5, %zmm11
    vpclmulqdq  $0x00, %zmm27, %zmm6, %zmm12
    vpternlogq  $0x96, %zmm7, %zmm8, %zmm0
    vpternlogq  $0x96, %zmm9, %zmm10, %zmm1
    vpternlogq  $0x96, %zmm11, %zmm12, %zmm2

    GF128_HORIZ_REDUCE_ZMM %xmm14, 0, 1, 2, %xmm15, 3, 4

.Lhorner_tail4_check:
    cmpq        $4, %rdx
    jb          .Lhorner_tail1_check

.Lhorner_tail4_loop:
    subq        $4, %rdx
    movq        %rdx, %rax
    shlq        $4, %rax
    vmovdqu64   (%rsi,%rax), %zmm3
    vpxorq      %zmm13, %zmm13, %zmm13
    vinserti32x4 $3, %xmm14, %zmm13, %zmm13
    vpxorq      %zmm13, %zmm3, %zmm3
    vpsrldq     $8, %zmm3, %zmm5
    vpclmulqdq  $0x00, %zmm16, %zmm3, %zmm0
    vpclmulqdq  $0x11, %zmm16, %zmm3, %zmm1
    vpxorq      %zmm3, %zmm5, %zmm5
    vpclmulqdq  $0x00, %zmm24, %zmm5, %zmm2
    GF128_HORIZ_REDUCE_ZMM %xmm14, 0, 1, 2, %xmm15, 3, 4
    cmpq        $4, %rdx
    jae         .Lhorner_tail4_loop

.Lhorner_tail1_check:
    testq       %rdx, %rdx
    jz          .Lhorner_store

.Lhorner_tail1_loop:
    decq        %rdx
    movq        %rdx, %rax
    shlq        $4, %rax
    vmovdqu     (%rsi,%rax), %xmm0
    vpxor       %xmm14, %xmm0, %xmm0
    GF128_MUL_XMM %xmm14, %xmm0, %xmm16, %xmm15, %xmm2, %xmm3, %xmm4, %xmm5
    testq       %rdx, %rdx
    jnz         .Lhorner_tail1_loop

.Lhorner_store:
    vmovdqu     %xmm14, (%rdi)
    vzeroupper
    ret
    .cfi_endproc
.size tpc_f128_horner_vpclmul_asm, .-tpc_f128_horner_vpclmul_asm

/* =========================================================================
 * void tpc_f128_mul_batch_vpclmul_asm(tpc_gf_t *out, const tpc_gf_t *a,
 *                                     const tpc_gf_t *b, size_t n)
 *   rdi = out, rsi = a, rdx = b, rcx = n
 *
 * 2x unrolled 4-lane VPCLMULQDQ (8 elements / iteration), interleaving
 * all 10 vpclmulqdq operations across the two independent ZMM vectors.
 * =========================================================================
 */
.balign 32
.globl tpc_f128_mul_batch_vpclmul_asm
.type tpc_f128_mul_batch_vpclmul_asm, @function
tpc_f128_mul_batch_vpclmul_asm:
    .cfi_startproc
    testq       %rcx, %rcx
    jz          .Lmulb_done
    vbroadcasti32x4 .Lgf128_poly(%rip), %zmm15

    cmpq        $8, %rcx
    jb          .Lmulb_tail4

.balign 32
.Lmulb_loop8:
    vmovdqu64   0(%rsi), %zmm0              /* a0 */
    vmovdqu64   0(%rdx), %zmm1              /* b0 */
    vmovdqu64   64(%rsi), %zmm8             /* a1 */
    vmovdqu64   64(%rdx), %zmm9             /* b1 */

    vpsrldq     $8, %zmm0, %zmm2
    vpsrldq     $8, %zmm1, %zmm3
    vpsrldq     $8, %zmm8, %zmm10
    vpsrldq     $8, %zmm9, %zmm11

    vpclmulqdq  $0x00, %zmm1, %zmm0, %zmm4  /* lo0 */
    vpclmulqdq  $0x00, %zmm9, %zmm8, %zmm12 /* lo1 */
    vpclmulqdq  $0x11, %zmm1, %zmm0, %zmm5  /* hi0 */
    vpclmulqdq  $0x11, %zmm9, %zmm8, %zmm13 /* hi1 */

    vpxorq      %zmm0, %zmm2, %zmm2         /* ax0 */
    vpxorq      %zmm1, %zmm3, %zmm3         /* bx0 */
    vpxorq      %zmm8, %zmm10, %zmm10       /* ax1 */
    vpxorq      %zmm9, %zmm11, %zmm11       /* bx1 */

    vpclmulqdq  $0x00, %zmm3, %zmm2, %zmm2  /* m0 = ax0 * bx0 */
    vpclmulqdq  $0x00, %zmm11, %zmm10, %zmm10 /* m1 = ax1 * bx1 */

    vpternlogq  $0x96, %zmm4, %zmm5, %zmm2  /* mid0 */
    vpternlogq  $0x96, %zmm12, %zmm13, %zmm10 /* mid1 */

    vpslldq     $8, %zmm2, %zmm6
    vpslldq     $8, %zmm10, %zmm14
    vpsrldq     $8, %zmm2, %zmm2
    vpsrldq     $8, %zmm10, %zmm10
    vpxorq      %zmm6, %zmm4, %zmm4         /* L0 */
    vpxorq      %zmm14, %zmm12, %zmm12      /* L1 */
    vpxorq      %zmm2, %zmm5, %zmm5         /* H0 */
    vpxorq      %zmm10, %zmm13, %zmm13      /* H1 */

    vpclmulqdq  $0x01, %zmm15, %zmm5, %zmm2 /* t1_0 */
    vpclmulqdq  $0x01, %zmm15, %zmm13, %zmm10 /* t1_1 */

    vpslldq     $8, %zmm2, %zmm6
    vpslldq     $8, %zmm10, %zmm14
    vpsrldq     $8, %zmm2, %zmm2
    vpsrldq     $8, %zmm10, %zmm10
    vpxorq      %zmm6, %zmm4, %zmm4         /* L1_0 */
    vpxorq      %zmm14, %zmm12, %zmm12      /* L1_1 */
    vpxorq      %zmm2, %zmm5, %zmm5         /* H1_0 */
    vpxorq      %zmm10, %zmm13, %zmm13      /* H1_1 */

    vpclmulqdq  $0x00, %zmm15, %zmm5, %zmm2
    vpclmulqdq  $0x00, %zmm15, %zmm13, %zmm10
    vpxorq      %zmm2, %zmm4, %zmm4
    vpxorq      %zmm10, %zmm12, %zmm12

    vmovdqu64   %zmm4, 0(%rdi)
    vmovdqu64   %zmm12, 64(%rdi)

    addq        $128, %rsi
    addq        $128, %rdx
    addq        $128, %rdi
    subq        $8, %rcx
    cmpq        $8, %rcx
    jae         .Lmulb_loop8

.Lmulb_tail4:
    cmpq        $4, %rcx
    jb          .Lmulb_tail1
    vmovdqu64   0(%rsi), %zmm0
    vmovdqu64   0(%rdx), %zmm1
    GF128_MUL_ZMM %zmm4, %zmm0, %zmm1, %zmm15, %zmm2, %zmm3, %zmm5, %zmm6
    vmovdqu64   %zmm4, 0(%rdi)
    addq        $64, %rsi
    addq        $64, %rdx
    addq        $64, %rdi
    subq        $4, %rcx

.Lmulb_tail1:
    testq       %rcx, %rcx
    jz          .Lmulb_done
.Lmulb_tail1_loop:
    vmovdqu     (%rsi), %xmm0
    vmovdqu     (%rdx), %xmm1
    GF128_MUL_XMM %xmm4, %xmm0, %xmm1, %xmm15, %xmm2, %xmm3, %xmm5, %xmm6
    vmovdqu     %xmm4, (%rdi)
    addq        $16, %rsi
    addq        $16, %rdx
    addq        $16, %rdi
    decq        %rcx
    jnz         .Lmulb_tail1_loop

.Lmulb_done:
    vzeroupper
    ret
    .cfi_endproc
.size tpc_f128_mul_batch_vpclmul_asm, .-tpc_f128_mul_batch_vpclmul_asm

/* =========================================================================
 * void tpc_f128_mul_add_batch_vpclmul_asm(tpc_gf_t *out, const tpc_gf_t *a,
 *                                         const tpc_gf_t *b, const tpc_gf_t *c,
 *                                         const tpc_gf_t *d, size_t n)
 *   rdi = out, rsi = a, rdx = b, rcx = c, r8 = d, r9 = n
 *
 * Computes out[i] = a[i]*b[i] + c[i]*d[i] with a single shared reduction
 * per pair. 2x unrolled (8 elements / iteration, 16 vpclmulqdq interleaved).
 * =========================================================================
 */
.balign 32
.globl tpc_f128_mul_add_batch_vpclmul_asm
.type tpc_f128_mul_add_batch_vpclmul_asm, @function
tpc_f128_mul_add_batch_vpclmul_asm:
    .cfi_startproc
    testq       %r9, %r9
    jz          .Lmadb_done
    vbroadcasti32x4 .Lgf128_poly(%rip), %zmm31

    cmpq        $8, %r9
    jb          .Lmadb_tail4

.balign 32
.Lmadb_loop8:
    /* Load both 4-lane groups (8 elements of a, b, c, d). */
    vmovdqu64   0(%rsi), %zmm0              /* a0 */
    vmovdqu64   0(%rdx), %zmm1              /* b0 */
    vmovdqu64   0(%rcx), %zmm2              /* c0 */
    vmovdqu64   0(%r8),  %zmm3              /* d0 */
    vmovdqu64   64(%rsi), %zmm16            /* a1 */
    vmovdqu64   64(%rdx), %zmm17            /* b1 */
    vmovdqu64   64(%rcx), %zmm18            /* c1 */
    vmovdqu64   64(%r8),  %zmm19            /* d1 */

    /* Karatsuba lo and hi products interleaved across group 0 and group 1. */
    vpclmulqdq  $0x00, %zmm1,  %zmm0,  %zmm4  /* a0.lo*b0.lo */
    vpclmulqdq  $0x00, %zmm17, %zmm16, %zmm20 /* a1.lo*b1.lo */
    vpclmulqdq  $0x00, %zmm3,  %zmm2,  %zmm5  /* c0.lo*d0.lo */
    vpclmulqdq  $0x00, %zmm19, %zmm18, %zmm21 /* c1.lo*d1.lo */
    vpclmulqdq  $0x11, %zmm1,  %zmm0,  %zmm6  /* a0.hi*b0.hi */
    vpclmulqdq  $0x11, %zmm17, %zmm16, %zmm22 /* a1.hi*b1.hi */
    vpclmulqdq  $0x11, %zmm3,  %zmm2,  %zmm7  /* c0.hi*d0.hi */
    vpclmulqdq  $0x11, %zmm19, %zmm18, %zmm23 /* c1.hi*d1.hi */

    /* Prepare Karatsuba half-XORs while lo/hi multiplies execute. */
    vpsrldq     $8, %zmm0, %zmm8
    vpsrldq     $8, %zmm1, %zmm9
    vpsrldq     $8, %zmm2, %zmm10
    vpsrldq     $8, %zmm3, %zmm11
    vpxorq      %zmm0, %zmm8,  %zmm8        /* ax0 */
    vpxorq      %zmm1, %zmm9,  %zmm9        /* bx0 */
    vpxorq      %zmm2, %zmm10, %zmm10       /* cx0 */
    vpxorq      %zmm3, %zmm11, %zmm11       /* dx0 */

    vpsrldq     $8, %zmm16, %zmm24
    vpsrldq     $8, %zmm17, %zmm25
    vpsrldq     $8, %zmm18, %zmm26
    vpsrldq     $8, %zmm19, %zmm27
    vpxorq      %zmm16, %zmm24, %zmm24      /* ax1 */
    vpxorq      %zmm17, %zmm25, %zmm25      /* bx1 */
    vpxorq      %zmm18, %zmm26, %zmm26      /* cx1 */
    vpxorq      %zmm19, %zmm27, %zmm27      /* dx1 */

    /* Combine lo and hi sums. */
    vpxorq      %zmm5,  %zmm4,  %zmm4       /* lo0 */
    vpxorq      %zmm21, %zmm20, %zmm20      /* lo1 */
    vpxorq      %zmm7,  %zmm6,  %zmm6       /* hi0 */
    vpxorq      %zmm23, %zmm22, %zmm22      /* hi1 */

    /* Karatsuba middle products. */
    vpclmulqdq  $0x00, %zmm9,  %zmm8,  %zmm8  /* ax0*bx0 */
    vpclmulqdq  $0x00, %zmm25, %zmm24, %zmm24 /* ax1*bx1 */
    vpclmulqdq  $0x00, %zmm11, %zmm10, %zmm10 /* cx0*dx0 */
    vpclmulqdq  $0x00, %zmm27, %zmm26, %zmm26 /* cx1*dx1 */

    vpxorq      %zmm10, %zmm8,  %zmm8
    vpxorq      %zmm26, %zmm24, %zmm24
    vpternlogq  $0x96, %zmm4,  %zmm6,  %zmm8  /* mid0 */
    vpternlogq  $0x96, %zmm20, %zmm22, %zmm24 /* mid1 */

    vpslldq     $8, %zmm8,  %zmm9
    vpslldq     $8, %zmm24, %zmm25
    vpsrldq     $8, %zmm8,  %zmm8
    vpsrldq     $8, %zmm24, %zmm24
    vpxorq      %zmm9,  %zmm4,  %zmm4       /* L0 */
    vpxorq      %zmm25, %zmm20, %zmm20      /* L1 */
    vpxorq      %zmm8,  %zmm6,  %zmm6       /* H0 */
    vpxorq      %zmm24, %zmm22, %zmm22      /* H1 */

    /* Shared 2-step reduction for both groups. */
    vpclmulqdq  $0x01, %zmm31, %zmm6,  %zmm8
    vpclmulqdq  $0x01, %zmm31, %zmm22, %zmm24
    vpslldq     $8, %zmm8,  %zmm9
    vpslldq     $8, %zmm24, %zmm25
    vpsrldq     $8, %zmm8,  %zmm8
    vpsrldq     $8, %zmm24, %zmm24
    vpxorq      %zmm9,  %zmm4,  %zmm4
    vpxorq      %zmm25, %zmm20, %zmm20
    vpxorq      %zmm8,  %zmm6,  %zmm6
    vpxorq      %zmm24, %zmm22, %zmm22
    vpclmulqdq  $0x00, %zmm31, %zmm6,  %zmm8
    vpclmulqdq  $0x00, %zmm31, %zmm22, %zmm24
    vpxorq      %zmm8,  %zmm4,  %zmm4
    vpxorq      %zmm24, %zmm20, %zmm20

    vmovdqu64   %zmm4,  0(%rdi)
    vmovdqu64   %zmm20, 64(%rdi)

    addq        $128, %rsi
    addq        $128, %rdx
    addq        $128, %rcx
    addq        $128, %r8
    addq        $128, %rdi
    subq        $8, %r9
    cmpq        $8, %r9
    jae         .Lmadb_loop8

.Lmadb_tail4:
    cmpq        $4, %r9
    jb          .Lmadb_tail1
    vmovdqu64   0(%rsi), %zmm0
    vmovdqu64   0(%rdx), %zmm1
    vmovdqu64   0(%rcx), %zmm2
    vmovdqu64   0(%r8),  %zmm3
    vpclmulqdq  $0x00, %zmm1, %zmm0, %zmm4
    vpclmulqdq  $0x00, %zmm3, %zmm2, %zmm5
    vpclmulqdq  $0x11, %zmm1, %zmm0, %zmm6
    vpclmulqdq  $0x11, %zmm3, %zmm2, %zmm7
    vpsrldq     $8, %zmm0, %zmm8
    vpsrldq     $8, %zmm1, %zmm9
    vpsrldq     $8, %zmm2, %zmm10
    vpsrldq     $8, %zmm3, %zmm11
    vpxorq      %zmm0, %zmm8,  %zmm8
    vpxorq      %zmm1, %zmm9,  %zmm9
    vpxorq      %zmm2, %zmm10, %zmm10
    vpxorq      %zmm3, %zmm11, %zmm11
    vpxorq      %zmm5, %zmm4,  %zmm4
    vpxorq      %zmm7, %zmm6,  %zmm6
    vpclmulqdq  $0x00, %zmm9,  %zmm8,  %zmm8
    vpclmulqdq  $0x00, %zmm11, %zmm10, %zmm10
    vpxorq      %zmm10, %zmm8, %zmm8
    vpternlogq  $0x96, %zmm4,  %zmm6,  %zmm8
    vpslldq     $8, %zmm8, %zmm9
    vpsrldq     $8, %zmm8, %zmm8
    vpxorq      %zmm9, %zmm4, %zmm4
    vpxorq      %zmm8, %zmm6, %zmm6
    vpclmulqdq  $0x01, %zmm31, %zmm6, %zmm8
    vpslldq     $8, %zmm8, %zmm9
    vpsrldq     $8, %zmm8, %zmm8
    vpxorq      %zmm9, %zmm4, %zmm4
    vpxorq      %zmm8, %zmm6, %zmm6
    vpclmulqdq  $0x00, %zmm31, %zmm6, %zmm8
    vpxorq      %zmm8, %zmm4, %zmm4
    vmovdqu64   %zmm4, 0(%rdi)
    addq        $64, %rsi
    addq        $64, %rdx
    addq        $64, %rcx
    addq        $64, %r8
    addq        $64, %rdi
    subq        $4, %r9

.Lmadb_tail1:
    testq       %r9, %r9
    jz          .Lmadb_done
.Lmadb_tail1_loop:
    vmovdqu     (%rsi), %xmm0
    vmovdqu     (%rdx), %xmm1
    vmovdqu     (%rcx), %xmm2
    vmovdqu     (%r8),  %xmm3
    vpclmulqdq  $0x00, %xmm1, %xmm0, %xmm4
    vpclmulqdq  $0x00, %xmm3, %xmm2, %xmm5
    vpclmulqdq  $0x11, %xmm1, %xmm0, %xmm6
    vpclmulqdq  $0x11, %xmm3, %xmm2, %xmm7
    vpsrldq     $8, %xmm0, %xmm8
    vpsrldq     $8, %xmm1, %xmm9
    vpsrldq     $8, %xmm2, %xmm10
    vpsrldq     $8, %xmm3, %xmm11
    vpxor       %xmm0, %xmm8,  %xmm8
    vpxor       %xmm1, %xmm9,  %xmm9
    vpxor       %xmm2, %xmm10, %xmm10
    vpxor       %xmm3, %xmm11, %xmm11
    vpxor       %xmm5, %xmm4,  %xmm4
    vpxor       %xmm7, %xmm6,  %xmm6
    vpclmulqdq  $0x00, %xmm9,  %xmm8,  %xmm8
    vpclmulqdq  $0x00, %xmm11, %xmm10, %xmm10
    vpxor       %xmm10, %xmm8, %xmm8
    vpternlogq  $0x96, %xmm4,  %xmm6,  %xmm8
    vpslldq     $8, %xmm8, %xmm9
    vpsrldq     $8, %xmm8, %xmm8
    vpxor       %xmm9, %xmm4, %xmm4
    vpxor       %xmm8, %xmm6, %xmm6
    vpclmulqdq  $0x01, %xmm31, %xmm6, %xmm8
    vpslldq     $8, %xmm8, %xmm9
    vpsrldq     $8, %xmm8, %xmm8
    vpxor       %xmm9, %xmm4, %xmm4
    vpxor       %xmm8, %xmm6, %xmm6
    vpclmulqdq  $0x00, %xmm31, %xmm6, %xmm8
    vpxorq      %xmm8, %xmm4, %xmm4
    vmovdqu     %xmm4, (%rdi)
    addq        $16, %rsi
    addq        $16, %rdx
    addq        $16, %rcx
    addq        $16, %r8
    addq        $16, %rdi
    decq        %r9
    jnz         .Lmadb_tail1_loop

.Lmadb_done:
    vzeroupper
    ret
    .cfi_endproc
.size tpc_f128_mul_add_batch_vpclmul_asm, .-tpc_f128_mul_add_batch_vpclmul_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX512 + VPCLMULQDQ */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
