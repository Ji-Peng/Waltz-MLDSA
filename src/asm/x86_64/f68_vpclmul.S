/*
 * Hand-written x86-64 AVX-512 + VPCLMULQDQ assembly kernels for F68
 * (F_2[x] / (x^68 + x^9 + 1)) multiply-accumulate and table-gate row checks:
 *   - tpc_f68_mul_acc_batch_vpclmul_asm
 *   - tpc_f68_row_checks_dot_vpclmul_asm
 *
 * Schedule summary:
 *   - Row-check dot product pins all chi vectors cv[0..7] in zmm16..zmm23
 *     and their Karatsuba half-XORs cx[0..7] in zmm24..zmm31 for the entire
 *     M-row loop (zero stack spills, no memcpy of chi).
 *   - Row bit masks are converted directly into AVX-512 opmasks (k1..k4)
 *     via vpunpcklbw/hbw + vptestmb + kshiftrw, eliminating scalar bit
 *     packing and mask table lookups.
 *   - Each 4-column trunc68 uses vpternlogq ($0xA8) to fuse (sr | carry) &
 *     mask68 into one instruction. Both S (sc) and Y (sigma) products are
 *     interleaved across the 6 vpclmulqdq ops per 4-column vector, and the
 *     horizontal fold + F68 reduction of S and Y are interleaved at row end.
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX512F__) && defined(__AVX512BW__) && \
    defined(__AVX512VL__) && defined(__VPCLMULQDQ__)

.section .rodata
.balign 16
.Lf68_mask68:
    .quad 0xFFFFFFFFFFFFFFFF
    .quad 0x000000000000000F
.balign 16
.Lf68_mask_hi:
    .quad 0x000000000000000F
    .quad 0x0000000000000000
.balign 16
.Lf68_ones16:
    .byte 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1

.text

/*
 * Inline F68 reduction: inputs w0, w1, w2; outputs reduced (w0, w1).
 * Clobbers tmp. Uses x^68 = x^9 + 1, x^128 = x^69 + x^60.
 */
.macro F68_REDUCE_GP w0, w1, w2, tmp
    movq        \w2, \tmp
    shlq        $5, \tmp
    xorq        \tmp, \w1
    movq        \w2, \tmp
    shrq        $4, \tmp
    xorq        \tmp, \w1
    shlq        $60, \w2
    xorq        \w2, \w0

    movq        \w1, \tmp
    shrq        $4, \tmp
    andq        $0xF, \w1
    xorq        \tmp, \w0
    movq        \tmp, \w2
    shlq        $9, \w2
    xorq        \w2, \w0
    shrq        $55, \tmp
    xorq        \tmp, \w1

    movq        \w1, \tmp
    shrq        $4, \tmp
    andq        $0xF, \w1
    xorq        \tmp, \w0
    shlq        $9, \tmp
    xorq        \tmp, \w0
.endm

/*
 * Vectorized trunc68 + Karatsuba half-XOR fused with only ONE Port-5
 * vpsrldq $8 (the shifted-down high word already sits in lane-low for
 * computing scv.hi = (x.hi >> 1) & 0xF on Port 0):
 *   x   <- trunc68(x)
 *   xox <- x.lo ^ x.hi (in low 64 bits of each 128-bit lane)
 * Constants: zmm15 = mask68, zmm13 = mask_hi = (0xF, 0)x4. Clobbers tmp.
 */
.macro TRUNC68_AND_XOR_ZMM x, xox, tmp
    vpsrldq     $8, \x, \xox                /* xox.lo = x.hi, xox.hi = 0 (Port 5) */
    vpsllq      $63, \xox, \tmp             /* tmp.lo = x.hi << 63 (Port 0) */
    vpsrlq      $1, \x, \x                  /* x = x >> 1 (Port 0) */
    vpsrlq      $1, \xox, \xox              /* xox.lo = x.hi >> 1 (Port 0) */
    vpternlogq  $0xA8, %zmm15, \tmp, \x     /* x = (x | tmp) & mask68 */
    vpternlogq  $0x6C, %zmm13, \x, \xox     /* xox = x ^ (xox & mask_hi) */
.endm

/*
 * Process one 4-column vector `vi` for row_checks_dot_all:
 *   init=1 initializes zlo..ysum directly; init=0 accumulates via vpxorq.
 *   cv_reg = cv[vi], cx_reg = cx[vi], kmask = opmask for these 4 columns.
 *   off = 64 * vi.
 *   Pointers: r8 = scp, r9 = mp, r10 = kp.
 *   Accumulators: zmm0=zlo, zmm1=zhi, zmm2=zsum, zmm3=ylo, zmm4=yhi, zmm5=ysum.
 *   Constants: zmm13=mask_hi, zmm14=d4, zmm15=mask68.
 *   Temps: zmm6..zmm12.
 */
.macro ROW_DOT_VEC4 off, cv_reg, cx_reg, kmask, init
    vmovdqu64   \off(%r8), %zmm6            /* sc */
    vmovdqu64   \off(%r9), %zmm7            /* mac */
    vpxorq      \off(%r10), %zmm7, %zmm7    /* mk = mac ^ key */
    TRUNC68_AND_XOR_ZMM %zmm6, %zmm8, %zmm10
    vpxorq      %zmm14, %zmm7, %zmm7{\kmask} /* mk ^ (bm ? d4 : 0) */
    TRUNC68_AND_XOR_ZMM %zmm7, %zmm9, %zmm11
.if \init
    vpclmulqdq  $0x00, \cv_reg, %zmm6, %zmm0
    vpclmulqdq  $0x00, \cv_reg, %zmm7, %zmm3
    vpclmulqdq  $0x11, \cv_reg, %zmm6, %zmm1
    vpclmulqdq  $0x11, \cv_reg, %zmm7, %zmm4
    vpclmulqdq  $0x00, \cx_reg, %zmm8, %zmm2
    vpclmulqdq  $0x00, \cx_reg, %zmm9, %zmm5
.else
    vpclmulqdq  $0x00, \cv_reg, %zmm6, %zmm10
    vpclmulqdq  $0x00, \cv_reg, %zmm7, %zmm11
    vpclmulqdq  $0x11, \cv_reg, %zmm6, %zmm12
    vpxorq      %zmm10, %zmm0, %zmm0
    vpxorq      %zmm11, %zmm3, %zmm3
    vpclmulqdq  $0x11, \cv_reg, %zmm7, %zmm10
    vpclmulqdq  $0x00, \cx_reg, %zmm8, %zmm11
    vpxorq      %zmm12, %zmm1, %zmm1
    vpclmulqdq  $0x00, \cx_reg, %zmm9, %zmm12
    vpxorq      %zmm10, %zmm4, %zmm4
    vpxorq      %zmm11, %zmm2, %zmm2
    vpxorq      %zmm12, %zmm5, %zmm5
.endif
.endm

/* =========================================================================
 * void tpc_f68_mul_acc_batch_vpclmul_asm(tpc_f68_acc_t *acc,
 *                                        const tpc_gf_t *a,
 *                                        const tpc_gf_t *b, size_t n)
 *   rdi = acc, rsi = a, rdx = b, rcx = n
 * =========================================================================
 */
.balign 32
.globl tpc_f68_mul_acc_batch_vpclmul_asm
.type tpc_f68_mul_acc_batch_vpclmul_asm, @function
tpc_f68_mul_acc_batch_vpclmul_asm:
    .cfi_startproc
    testq       %rcx, %rcx
    jz          .Lf68b_ret

    vpxorq      %zmm0, %zmm0, %zmm0         /* slo */
    vpxorq      %zmm1, %zmm1, %zmm1         /* shi */
    vpxorq      %zmm2, %zmm2, %zmm2         /* ssum */

    cmpq        $8, %rcx
    jb          .Lf68b_tail4

.balign 32
.Lf68b_loop8:
    vmovdqu64   0(%rsi),  %zmm3
    vmovdqu64   0(%rdx),  %zmm4
    vmovdqu64   64(%rsi), %zmm5
    vmovdqu64   64(%rdx), %zmm6

    vpsrldq     $8, %zmm3, %zmm7
    vpsrldq     $8, %zmm4, %zmm8
    vpsrldq     $8, %zmm5, %zmm9
    vpsrldq     $8, %zmm6, %zmm10

    vpclmulqdq  $0x00, %zmm4, %zmm3, %zmm11
    vpclmulqdq  $0x00, %zmm6, %zmm5, %zmm12
    vpclmulqdq  $0x11, %zmm4, %zmm3, %zmm13
    vpclmulqdq  $0x11, %zmm6, %zmm5, %zmm14

    vpxorq      %zmm3, %zmm7,  %zmm7
    vpxorq      %zmm4, %zmm8,  %zmm8
    vpxorq      %zmm5, %zmm9,  %zmm9
    vpxorq      %zmm6, %zmm10, %zmm10

    vpternlogq  $0x96, %zmm11, %zmm12, %zmm0
    vpternlogq  $0x96, %zmm13, %zmm14, %zmm1

    vpclmulqdq  $0x00, %zmm8,  %zmm7, %zmm11
    vpclmulqdq  $0x00, %zmm10, %zmm9, %zmm12
    vpternlogq  $0x96, %zmm11, %zmm12, %zmm2

    addq        $128, %rsi
    addq        $128, %rdx
    subq        $8, %rcx
    cmpq        $8, %rcx
    jae         .Lf68b_loop8

.Lf68b_tail4:
    cmpq        $4, %rcx
    jb          .Lf68b_fold
    vmovdqu64   0(%rsi), %zmm3
    vmovdqu64   0(%rdx), %zmm4
    vpsrldq     $8, %zmm3, %zmm7
    vpsrldq     $8, %zmm4, %zmm8
    vpclmulqdq  $0x00, %zmm4, %zmm3, %zmm11
    vpclmulqdq  $0x11, %zmm4, %zmm3, %zmm12
    vpxorq      %zmm3, %zmm7, %zmm7
    vpxorq      %zmm4, %zmm8, %zmm8
    vpclmulqdq  $0x00, %zmm8, %zmm7, %zmm13
    vpxorq      %zmm11, %zmm0, %zmm0
    vpxorq      %zmm12, %zmm1, %zmm1
    vpxorq      %zmm13, %zmm2, %zmm2
    addq        $64, %rsi
    addq        $64, %rdx
    subq        $4, %rcx

.Lf68b_fold:
    /* Fold 512 -> 128 in slo (xmm0), shi (xmm1), ssum (xmm2). */
    vextracti64x4 $1, %zmm0, %ymm3
    vextracti64x4 $1, %zmm1, %ymm4
    vextracti64x4 $1, %zmm2, %ymm5
    vpxor       %ymm3, %ymm0, %ymm0
    vpxor       %ymm4, %ymm1, %ymm1
    vpxor       %ymm5, %ymm2, %ymm2
    vextracti128 $1, %ymm0, %xmm3
    vextracti128 $1, %ymm1, %xmm4
    vextracti128 $1, %ymm2, %xmm5
    vpxor       %xmm3, %xmm0, %xmm0
    vpxor       %xmm4, %xmm1, %xmm1
    vpxor       %xmm5, %xmm2, %xmm2

    testq       %rcx, %rcx
    jz          .Lf68b_finish

.Lf68b_tail1_loop:
    vmovdqu     (%rsi), %xmm3
    vmovdqu     (%rdx), %xmm4
    vpsrldq     $8, %xmm3, %xmm7
    vpsrldq     $8, %xmm4, %xmm8
    vpclmulqdq  $0x00, %xmm4, %xmm3, %xmm5
    vpclmulqdq  $0x11, %xmm4, %xmm3, %xmm6
    vpxor       %xmm3, %xmm7, %xmm7
    vpxor       %xmm4, %xmm8, %xmm8
    vpclmulqdq  $0x00, %xmm8, %xmm7, %xmm7
    vpxor       %xmm5, %xmm0, %xmm0
    vpxor       %xmm6, %xmm1, %xmm1
    vpxor       %xmm7, %xmm2, %xmm2
    addq        $16, %rsi
    addq        $16, %rdx
    decq        %rcx
    jnz         .Lf68b_tail1_loop

.Lf68b_finish:
    vpternlogq  $0x96, %xmm0, %xmm1, %xmm2  /* smid = ssum ^ slo ^ shi */
    vpslldq     $8, %xmm2, %xmm3
    vpsrldq     $8, %xmm2, %xmm2
    vpxor       %xmm3, %xmm0, %xmm0         /* sL */
    vpxor       %xmm2, %xmm1, %xmm1         /* sH */
    vmovq       %xmm0, %rax
    vpextrq     $1, %xmm0, %r8
    vmovq       %xmm1, %r9
    xorq        %rax, 0(%rdi)
    xorq        %r8,  8(%rdi)
    xorq        %r9,  16(%rdi)
    vzeroupper
.Lf68b_ret:
    ret
    .cfi_endproc
.size tpc_f68_mul_acc_batch_vpclmul_asm, .-tpc_f68_mul_acc_batch_vpclmul_asm

/* =========================================================================
 * void tpc_f68_row_checks_dot_vpclmul_asm(const tpc_f68_row_dot_args_t *args)
 *   rdi = args:
 *     0: delta, 8: chi, 16: sc, 24: bits, 32: macs, 40: keys,
 *     48: S, 56: Y, 64: qpad, 72: M, 80: l (16 or 32)
 * =========================================================================
 */
.balign 32
.globl tpc_f68_row_checks_dot_vpclmul_asm
.type tpc_f68_row_checks_dot_vpclmul_asm, @function
tpc_f68_row_checks_dot_vpclmul_asm:
    .cfi_startproc
    pushq       %rbx
    .cfi_def_cfa_offset 16
    .cfi_offset rbx, -16
    pushq       %rbp
    .cfi_def_cfa_offset 24
    .cfi_offset rbp, -24
    pushq       %r12
    .cfi_def_cfa_offset 32
    .cfi_offset r12, -32
    pushq       %r13
    .cfi_def_cfa_offset 40
    .cfi_offset r13, -40
    pushq       %r14
    .cfi_def_cfa_offset 48
    .cfi_offset r14, -48
    pushq       %r15
    .cfi_def_cfa_offset 56
    .cfi_offset r15, -56

    movq        72(%rdi), %rbx              /* rbx = M */
    testq       %rbx, %rbx
    jz          .Lrd_done

    movq        0(%rdi),  %rax              /* delta ptr */
    vbroadcasti32x4 (%rax), %zmm14          /* zmm14 = d4 */
    vbroadcasti32x4 .Lf68_mask68(%rip), %zmm15
    vbroadcasti32x4 .Lf68_mask_hi(%rip), %zmm13

    movq        8(%rdi),  %rax              /* chi ptr */
    movq        16(%rdi), %r8               /* r8  = scp */
    movq        24(%rdi), %r11              /* r11 = bp */
    movq        32(%rdi), %r9               /* r9  = mp */
    movq        40(%rdi), %r10              /* r10 = kp */
    movq        48(%rdi), %r12              /* r12 = S */
    movq        56(%rdi), %r13              /* r13 = Y */
    movq        64(%rdi), %r14              /* r14 = qpad */
    movl        80(%rdi), %r15d             /* r15d = l (16 or 32) */

    /* Pin cv[0..3] in zmm16..zmm19 and cx[0..3] in zmm24..zmm27. */
    vmovdqu64   0(%rax),   %zmm16
    vmovdqu64   64(%rax),  %zmm17
    vmovdqu64   128(%rax), %zmm18
    vmovdqu64   192(%rax), %zmm19
    vpsrldq     $8, %zmm16, %zmm24
    vpsrldq     $8, %zmm17, %zmm25
    vpsrldq     $8, %zmm18, %zmm26
    vpsrldq     $8, %zmm19, %zmm27
    vpxorq      %zmm16, %zmm24, %zmm24
    vpxorq      %zmm17, %zmm25, %zmm25
    vpxorq      %zmm18, %zmm26, %zmm26
    vpxorq      %zmm19, %zmm27, %zmm27

    cmpl        $32, %r15d
    je          .Lrd_setup32

    /* --------------------- Fast loop for l = 16 --------------------- */
.balign 32
.Lrd_loop16:
    /* Build 4 opmasks k1..k4 directly from 16 bytes of bp. */
    vmovdqu     (%r11), %xmm6
    vpunpcklbw  %xmm6, %xmm6, %xmm7
    vpunpckhbw  %xmm6, %xmm6, %xmm8
    vptestmb    .Lf68_ones16(%rip), %xmm7, %k1
    vptestmb    .Lf68_ones16(%rip), %xmm8, %k2
    kshiftrw    $8, %k1, %k3
    kshiftrw    $8, %k2, %k4

    ROW_DOT_VEC4 0,   %zmm16, %zmm24, %k1, 1
    ROW_DOT_VEC4 64,  %zmm17, %zmm25, %k3, 0
    ROW_DOT_VEC4 128, %zmm18, %zmm26, %k2, 0
    ROW_DOT_VEC4 192, %zmm19, %zmm27, %k4, 0

    /* Interleaved Karatsuba finish and 512 -> 128 fold for S and Y. */
    vpternlogq  $0x96, %zmm0, %zmm1, %zmm2  /* zmid */
    vpternlogq  $0x96, %zmm3, %zmm4, %zmm5  /* ymid */
    vpslldq     $8, %zmm2, %zmm6
    vpslldq     $8, %zmm5, %zmm7
    vpsrldq     $8, %zmm2, %zmm2
    vpsrldq     $8, %zmm5, %zmm5
    vpxorq      %zmm6, %zmm0, %zmm0         /* zL */
    vpxorq      %zmm7, %zmm3, %zmm3         /* yL */
    vpxorq      %zmm2, %zmm1, %zmm1         /* zH */
    vpxorq      %zmm5, %zmm4, %zmm4         /* yH */

    vextracti64x4 $1, %zmm0, %ymm6
    vextracti64x4 $1, %zmm1, %ymm7
    vextracti64x4 $1, %zmm3, %ymm8
    vextracti64x4 $1, %zmm4, %ymm9
    vpxor       %ymm6, %ymm0, %ymm0
    vpxor       %ymm7, %ymm1, %ymm1
    vpxor       %ymm8, %ymm3, %ymm3
    vpxor       %ymm9, %ymm4, %ymm4

    vextracti128 $1, %ymm0, %xmm6
    vextracti128 $1, %ymm1, %xmm7
    vextracti128 $1, %ymm3, %xmm8
    vextracti128 $1, %ymm4, %xmm9
    vpxor       %xmm6, %xmm0, %xmm0         /* zL128 */
    vpxor       %xmm7, %xmm1, %xmm1         /* zH128 */
    vpxor       %xmm8, %xmm3, %xmm3         /* yL128 */
    vpxor       %xmm9, %xmm4, %xmm4         /* yH128 */

    /* Reduce S and store S[rho]. */
    vmovq       %xmm0, %rax
    vpextrq     $1, %xmm0, %rcx
    vmovq       %xmm1, %rdx
    F68_REDUCE_GP %rax, %rcx, %rdx, %rsi
    movq        %rax, 0(%r12)
    movq        %rcx, 8(%r12)

    /* Reduce Y, store Y[rho], and XOR into qpad[rho]. */
    vmovq       %xmm3, %rax
    vpextrq     $1, %xmm3, %rcx
    vmovq       %xmm4, %rdx
    F68_REDUCE_GP %rax, %rcx, %rdx, %rsi
    movq        %rax, 0(%r13)
    movq        %rcx, 8(%r13)
    xorq        %rax, 0(%r14)
    xorq        %rcx, 8(%r14)

    addq        $256, %r8
    addq        $16,  %r11
    addq        $256, %r9
    addq        $256, %r10
    addq        $16,  %r12
    addq        $16,  %r13
    addq        $16,  %r14
    decq        %rbx
    jnz         .Lrd_loop16
    jmp         .Lrd_done

    /* --------------------- Fast loop for l = 32 --------------------- */
.Lrd_setup32:
    /* Pin cv[4..7] in zmm20..zmm23 and cx[4..7] in zmm28..zmm31. */
    vmovdqu64   256(%rax), %zmm20
    vmovdqu64   320(%rax), %zmm21
    vmovdqu64   384(%rax), %zmm22
    vmovdqu64   448(%rax), %zmm23
    vpsrldq     $8, %zmm20, %zmm28
    vpsrldq     $8, %zmm21, %zmm29
    vpsrldq     $8, %zmm22, %zmm30
    vpsrldq     $8, %zmm23, %zmm31
    vpxorq      %zmm20, %zmm28, %zmm28
    vpxorq      %zmm21, %zmm29, %zmm29
    vpxorq      %zmm22, %zmm30, %zmm30
    vpxorq      %zmm23, %zmm31, %zmm31

.balign 32
.Lrd_loop32:
    /* First 16 columns (k1..k4). */
    vmovdqu     0(%r11), %xmm6
    vpunpcklbw  %xmm6, %xmm6, %xmm7
    vpunpckhbw  %xmm6, %xmm6, %xmm8
    vptestmb    .Lf68_ones16(%rip), %xmm7, %k1
    vptestmb    .Lf68_ones16(%rip), %xmm8, %k2
    kshiftrw    $8, %k1, %k3
    kshiftrw    $8, %k2, %k4

    ROW_DOT_VEC4 0,   %zmm16, %zmm24, %k1, 1
    ROW_DOT_VEC4 64,  %zmm17, %zmm25, %k3, 0
    ROW_DOT_VEC4 128, %zmm18, %zmm26, %k2, 0
    ROW_DOT_VEC4 192, %zmm19, %zmm27, %k4, 0

    /* Second 16 columns (k1..k4 reused). */
    vmovdqu     16(%r11), %xmm6
    vpunpcklbw  %xmm6, %xmm6, %xmm7
    vpunpckhbw  %xmm6, %xmm6, %xmm8
    vptestmb    .Lf68_ones16(%rip), %xmm7, %k1
    vptestmb    .Lf68_ones16(%rip), %xmm8, %k2
    kshiftrw    $8, %k1, %k3
    kshiftrw    $8, %k2, %k4

    ROW_DOT_VEC4 256, %zmm20, %zmm28, %k1, 0
    ROW_DOT_VEC4 320, %zmm21, %zmm29, %k3, 0
    ROW_DOT_VEC4 384, %zmm22, %zmm30, %k2, 0
    ROW_DOT_VEC4 448, %zmm23, %zmm31, %k4, 0

    /* Interleaved Karatsuba finish and 512 -> 128 fold for S and Y. */
    vpternlogq  $0x96, %zmm0, %zmm1, %zmm2
    vpternlogq  $0x96, %zmm3, %zmm4, %zmm5
    vpslldq     $8, %zmm2, %zmm6
    vpslldq     $8, %zmm5, %zmm7
    vpsrldq     $8, %zmm2, %zmm2
    vpsrldq     $8, %zmm5, %zmm5
    vpxorq      %zmm6, %zmm0, %zmm0
    vpxorq      %zmm7, %zmm3, %zmm3
    vpxorq      %zmm2, %zmm1, %zmm1
    vpxorq      %zmm5, %zmm4, %zmm4

    vextracti64x4 $1, %zmm0, %ymm6
    vextracti64x4 $1, %zmm1, %ymm7
    vextracti64x4 $1, %zmm3, %ymm8
    vextracti64x4 $1, %zmm4, %ymm9
    vpxor       %ymm6, %ymm0, %ymm0
    vpxor       %ymm7, %ymm1, %ymm1
    vpxor       %ymm8, %ymm3, %ymm3
    vpxor       %ymm9, %ymm4, %ymm4

    vextracti128 $1, %ymm0, %xmm6
    vextracti128 $1, %ymm1, %xmm7
    vextracti128 $1, %ymm3, %xmm8
    vextracti128 $1, %ymm4, %xmm9
    vpxor       %xmm6, %xmm0, %xmm0
    vpxor       %xmm7, %xmm1, %xmm1
    vpxor       %xmm8, %xmm3, %xmm3
    vpxor       %xmm9, %xmm4, %xmm4

    vmovq       %xmm0, %rax
    vpextrq     $1, %xmm0, %rcx
    vmovq       %xmm1, %rdx
    F68_REDUCE_GP %rax, %rcx, %rdx, %rsi
    movq        %rax, 0(%r12)
    movq        %rcx, 8(%r12)

    vmovq       %xmm3, %rax
    vpextrq     $1, %xmm3, %rcx
    vmovq       %xmm4, %rdx
    F68_REDUCE_GP %rax, %rcx, %rdx, %rsi
    movq        %rax, 0(%r13)
    movq        %rcx, 8(%r13)
    xorq        %rax, 0(%r14)
    xorq        %rcx, 8(%r14)

    addq        $512, %r8
    addq        $32,  %r11
    addq        $512, %r9
    addq        $512, %r10
    addq        $16,  %r12
    addq        $16,  %r13
    addq        $16,  %r14
    decq        %rbx
    jnz         .Lrd_loop32

.Lrd_done:
    vzeroupper
    popq        %r15
    .cfi_def_cfa_offset 48
    popq        %r14
    .cfi_def_cfa_offset 40
    popq        %r13
    .cfi_def_cfa_offset 32
    popq        %r12
    .cfi_def_cfa_offset 24
    popq        %rbp
    .cfi_def_cfa_offset 16
    popq        %rbx
    .cfi_def_cfa_offset 8
    ret
    .cfi_endproc
.size tpc_f68_row_checks_dot_vpclmul_asm, .-tpc_f68_row_checks_dot_vpclmul_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX512 + VPCLMULQDQ */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
