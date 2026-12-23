/*
 * Hand-written x86-64 AVX-512BW assembly kernel for the sparse challenge
 * negacyclic product accumulation `tpc_chal_mul_acc_u16` (width <= 8,
 * tot = 256 * width):
 *   - tpc_chal_mul_acc_u16_avx512_asm
 *
 * Schedule summary:
 *   - Builds the doubled negacyclic buffer in2[0..tot-1] = -in,
 *     in2[tot..2*tot-1] = +in using 4x-unrolled 512-bit ZMM stores.
 *   - For the hot width == 8 path (tot == 2048, where every shifted pointer
 *     is 16-byte aligned into the 64-byte-aligned in2 buffer):
 *     Unaligned 512-bit loads split a 64-byte cache line on 75% of offsets,
 *     halving L1d load throughput. Instead, we partition ptr_add and ptr_sub
 *     into 4 alignment buckets by (ptr & 63) in {0, 16, 32, 48}, storing
 *     the 64-byte-aligned base address (ptr & ~63). Each bucket accumulates
 *     with 100% 64-byte-aligned vpaddw/vpsubw loads (zero cache-line splits,
 *     two 512-bit loads/cycle), using 16 ZMM accumulators (1 KiB/pass) and
 *     17 aligned bucket ZMMs (zmm15..zmm31, saving only zmm15 to L1 stack
 *     between buckets). Each non-zero bucket shifts once at bucket end via
 *     valignq ($2 / $4 / $6), amortizing alignment across all ~15 entries.
 *   - Other widths (1..7) use 16-ZMM (512 u16s) + 8-ZMM (256 u16s) passes.
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX512F__) && defined(__AVX512BW__)

.text

/* Accumulate 17 aligned ZMMs (zmm15..zmm31) for one alignment bucket. */
.macro BUCKET17_ACC b_add_off, b_add_cnt, b_sub_off, b_sub_cnt, shift_q, lbl
    movq        \b_add_cnt(%rsp), %rcx
    movq        \b_sub_cnt(%rsp), %rdx
    movq        %rcx, %r14
    orq         %rdx, %r14
    jz          .Lskip_\lbl

    vpxorq      %zmm15, %zmm15, %zmm15
    vpxorq      %zmm16, %zmm16, %zmm16
    vpxorq      %zmm17, %zmm17, %zmm17
    vpxorq      %zmm18, %zmm18, %zmm18
    vpxorq      %zmm19, %zmm19, %zmm19
    vpxorq      %zmm20, %zmm20, %zmm20
    vpxorq      %zmm21, %zmm21, %zmm21
    vpxorq      %zmm22, %zmm22, %zmm22
    vpxorq      %zmm23, %zmm23, %zmm23
    vpxorq      %zmm24, %zmm24, %zmm24
    vpxorq      %zmm25, %zmm25, %zmm25
    vpxorq      %zmm26, %zmm26, %zmm26
    vpxorq      %zmm27, %zmm27, %zmm27
    vpxorq      %zmm28, %zmm28, %zmm28
    vpxorq      %zmm29, %zmm29, %zmm29
    vpxorq      %zmm30, %zmm30, %zmm30
    vpxorq      %zmm31, %zmm31, %zmm31

    testq       %rcx, %rcx
    jz          .Lsub_\lbl
    leaq        \b_add_off(%rsp), %r14
    leaq        (%r14,%rcx,8), %r15
.balign 32
.Ladd_loop_\lbl:
    movq        (%r14), %r13
    addq        $8, %r14
    addq        %rsi, %r13
    vpaddw      0(%r13),    %zmm15, %zmm15
    vpaddw      64(%r13),   %zmm16, %zmm16
    vpaddw      128(%r13),  %zmm17, %zmm17
    vpaddw      192(%r13),  %zmm18, %zmm18
    vpaddw      256(%r13),  %zmm19, %zmm19
    vpaddw      320(%r13),  %zmm20, %zmm20
    vpaddw      384(%r13),  %zmm21, %zmm21
    vpaddw      448(%r13),  %zmm22, %zmm22
    vpaddw      512(%r13),  %zmm23, %zmm23
    vpaddw      576(%r13),  %zmm24, %zmm24
    vpaddw      640(%r13),  %zmm25, %zmm25
    vpaddw      704(%r13),  %zmm26, %zmm26
    vpaddw      768(%r13),  %zmm27, %zmm27
    vpaddw      832(%r13),  %zmm28, %zmm28
    vpaddw      896(%r13),  %zmm29, %zmm29
    vpaddw      960(%r13),  %zmm30, %zmm30
    vpaddw      1024(%r13), %zmm31, %zmm31
    cmpq        %r15, %r14
    jb          .Ladd_loop_\lbl

.Lsub_\lbl:
    testq       %rdx, %rdx
    jz          .Lmerge_\lbl
    leaq        \b_sub_off(%rsp), %r14
    leaq        (%r14,%rdx,8), %r15
.balign 32
.Lsub_loop_\lbl:
    movq        (%r14), %r13
    addq        $8, %r14
    addq        %rsi, %r13
    vpsubw      0(%r13),    %zmm15, %zmm15
    vpsubw      64(%r13),   %zmm16, %zmm16
    vpsubw      128(%r13),  %zmm17, %zmm17
    vpsubw      192(%r13),  %zmm18, %zmm18
    vpsubw      256(%r13),  %zmm19, %zmm19
    vpsubw      320(%r13),  %zmm20, %zmm20
    vpsubw      384(%r13),  %zmm21, %zmm21
    vpsubw      448(%r13),  %zmm22, %zmm22
    vpsubw      512(%r13),  %zmm23, %zmm23
    vpsubw      576(%r13),  %zmm24, %zmm24
    vpsubw      640(%r13),  %zmm25, %zmm25
    vpsubw      704(%r13),  %zmm26, %zmm26
    vpsubw      768(%r13),  %zmm27, %zmm27
    vpsubw      832(%r13),  %zmm28, %zmm28
    vpsubw      896(%r13),  %zmm29, %zmm29
    vpsubw      960(%r13),  %zmm30, %zmm30
    vpsubw      1024(%r13), %zmm31, %zmm31
    cmpq        %r15, %r14
    jb          .Lsub_loop_\lbl

.Lmerge_\lbl:
    /* Align by shift_q qwords (2, 4, or 6) once and fold into zmm0..zmm14 + [rsp]. */
    valignq     $\shift_q, %zmm15, %zmm16, %zmm15
    valignq     $\shift_q, %zmm16, %zmm17, %zmm16
    valignq     $\shift_q, %zmm17, %zmm18, %zmm17
    valignq     $\shift_q, %zmm18, %zmm19, %zmm18
    vpaddw      %zmm15, %zmm0, %zmm0
    vpaddw      %zmm16, %zmm1, %zmm1
    vpaddw      %zmm17, %zmm2, %zmm2
    vpaddw      %zmm18, %zmm3, %zmm3

    valignq     $\shift_q, %zmm19, %zmm20, %zmm19
    valignq     $\shift_q, %zmm20, %zmm21, %zmm20
    valignq     $\shift_q, %zmm21, %zmm22, %zmm21
    valignq     $\shift_q, %zmm22, %zmm23, %zmm22
    vpaddw      %zmm19, %zmm4, %zmm4
    vpaddw      %zmm20, %zmm5, %zmm5
    vpaddw      %zmm21, %zmm6, %zmm6
    vpaddw      %zmm22, %zmm7, %zmm7

    valignq     $\shift_q, %zmm23, %zmm24, %zmm23
    valignq     $\shift_q, %zmm24, %zmm25, %zmm24
    valignq     $\shift_q, %zmm25, %zmm26, %zmm25
    valignq     $\shift_q, %zmm26, %zmm27, %zmm26
    vpaddw      %zmm23, %zmm8,  %zmm8
    vpaddw      %zmm24, %zmm9,  %zmm9
    vpaddw      %zmm25, %zmm10, %zmm10
    vpaddw      %zmm26, %zmm11, %zmm11

    valignq     $\shift_q, %zmm27, %zmm28, %zmm27
    valignq     $\shift_q, %zmm28, %zmm29, %zmm28
    valignq     $\shift_q, %zmm29, %zmm30, %zmm29
    valignq     $\shift_q, %zmm30, %zmm31, %zmm30
    vpaddw      %zmm27, %zmm12, %zmm12
    vpaddw      %zmm28, %zmm13, %zmm13
    vpaddw      %zmm29, %zmm14, %zmm14
    vpaddw      0(%rsp), %zmm30, %zmm30
    vmovdqa64   %zmm30, 0(%rsp)
.Lskip_\lbl:
.endm

/* =========================================================================
 * void tpc_chal_mul_acc_u16_avx512_asm(const tpc_chal_u16_args_t *args)
 *   rdi = args:
 *     0: acc, 8: in, 16: in2, 24: tot (multiple of 256),
 *     32: ptr_add, 40: n_add, 48: ptr_sub, 56: n_sub
 * =========================================================================
 */
.balign 32
.globl tpc_chal_mul_acc_u16_avx512_asm
.type tpc_chal_mul_acc_u16_avx512_asm, @function
tpc_chal_mul_acc_u16_avx512_asm:
    .cfi_startproc
    pushq       %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset rbp, -16
    movq        %rsp, %rbp
    .cfi_def_cfa_register rbp
    pushq       %rbx
    .cfi_offset rbx, -24
    pushq       %r12
    .cfi_offset r12, -32
    pushq       %r13
    .cfi_offset r13, -40
    pushq       %r14
    .cfi_offset r14, -48
    pushq       %r15
    .cfi_offset r15, -56

    movq        0(%rdi),  %r8               /* r8  = acc */
    movq        8(%rdi),  %rsi              /* rsi = in */
    movq        16(%rdi), %rdx              /* rdx = in2 */
    movq        24(%rdi), %r9               /* r9  = tot (u16s) */
    shlq        $1, %r9                     /* r9  = tot_bytes */
    leaq        (%rdx,%r9), %rcx            /* rcx = in2 + tot */

    /* Build doubled negacyclic buffer in2: 4x ZMM (256 B) per iteration. */
    vpxorq      %zmm16, %zmm16, %zmm16
    xorq        %rax, %rax
.balign 32
.Lch512_neg_loop:
    vmovdqu64   0(%rsi,%rax),   %zmm0
    vmovdqu64   64(%rsi,%rax),  %zmm1
    vmovdqu64   128(%rsi,%rax), %zmm2
    vmovdqu64   192(%rsi,%rax), %zmm3
    vpsubw      %zmm0, %zmm16, %zmm4
    vpsubw      %zmm1, %zmm16, %zmm5
    vpsubw      %zmm2, %zmm16, %zmm6
    vpsubw      %zmm3, %zmm16, %zmm7
    vmovdqa64   %zmm4, 0(%rdx,%rax)
    vmovdqa64   %zmm5, 64(%rdx,%rax)
    vmovdqa64   %zmm6, 128(%rdx,%rax)
    vmovdqa64   %zmm7, 192(%rdx,%rax)
    vmovdqa64   %zmm0, 0(%rcx,%rax)
    vmovdqa64   %zmm1, 64(%rcx,%rax)
    vmovdqa64   %zmm2, 128(%rcx,%rax)
    vmovdqa64   %zmm3, 192(%rcx,%rax)
    addq        $256, %rax
    cmpq        %r9, %rax
    jb          .Lch512_neg_loop

    movq        32(%rdi), %r10              /* r10 = ptr_add */
    movq        40(%rdi), %r11              /* r11 = n_add */
    movq        48(%rdi), %rbx              /* rbx = ptr_sub */
    movq        56(%rdi), %r12              /* r12 = n_sub */

    /*
     * Fast 4-bucket 64-byte-aligned path when tot_bytes == 4096 (width == 8,
     * where every shifted pointer is 16-byte aligned into 64B-aligned in2).
     */
    cmpq        $4096, %r9
    je          .Lch512_w8_aligned

    /* General path for widths 1..7 (16-ZMM loop + 8-ZMM tail). */
    leaq        (%r10,%r11,8), %r11
    leaq        (%rbx,%r12,8), %r12
    xorq        %rsi, %rsi
    cmpq        $1024, %r9
    jb          .Lch512_tail512

.balign 32
.Lch512_outer16:
    leaq        (%r8,%rsi), %rax
    vmovdqu64   0(%rax),   %zmm0
    vmovdqu64   64(%rax),  %zmm1
    vmovdqu64   128(%rax), %zmm2
    vmovdqu64   192(%rax), %zmm3
    vmovdqu64   256(%rax), %zmm4
    vmovdqu64   320(%rax), %zmm5
    vmovdqu64   384(%rax), %zmm6
    vmovdqu64   448(%rax), %zmm7
    vmovdqu64   512(%rax), %zmm8
    vmovdqu64   576(%rax), %zmm9
    vmovdqu64   640(%rax), %zmm10
    vmovdqu64   704(%rax), %zmm11
    vmovdqu64   768(%rax), %zmm12
    vmovdqu64   832(%rax), %zmm13
    vmovdqu64   896(%rax), %zmm14
    vmovdqu64   960(%rax), %zmm15

    movq        %r10, %rcx
    cmpq        %r11, %rcx
    jae         .Lch512_sub16_check
.balign 32
.Lch512_add16:
    movq        (%rcx), %rdx
    addq        $8, %rcx
    addq        %rsi, %rdx
    vpaddw      0(%rdx),   %zmm0,  %zmm0
    vpaddw      64(%rdx),  %zmm1,  %zmm1
    vpaddw      128(%rdx), %zmm2,  %zmm2
    vpaddw      192(%rdx), %zmm3,  %zmm3
    vpaddw      256(%rdx), %zmm4,  %zmm4
    vpaddw      320(%rdx), %zmm5,  %zmm5
    vpaddw      384(%rdx), %zmm6,  %zmm6
    vpaddw      448(%rdx), %zmm7,  %zmm7
    vpaddw      512(%rdx), %zmm8,  %zmm8
    vpaddw      576(%rdx), %zmm9,  %zmm9
    vpaddw      640(%rdx), %zmm10, %zmm10
    vpaddw      704(%rdx), %zmm11, %zmm11
    vpaddw      768(%rdx), %zmm12, %zmm12
    vpaddw      832(%rdx), %zmm13, %zmm13
    vpaddw      896(%rdx), %zmm14, %zmm14
    vpaddw      960(%rdx), %zmm15, %zmm15
    cmpq        %r11, %rcx
    jb          .Lch512_add16

.Lch512_sub16_check:
    movq        %rbx, %rcx
    cmpq        %r12, %rcx
    jae         .Lch512_store16
.balign 32
.Lch512_sub16:
    movq        (%rcx), %rdx
    addq        $8, %rcx
    addq        %rsi, %rdx
    vpsubw      0(%rdx),   %zmm0,  %zmm0
    vpsubw      64(%rdx),  %zmm1,  %zmm1
    vpsubw      128(%rdx), %zmm2,  %zmm2
    vpsubw      192(%rdx), %zmm3,  %zmm3
    vpsubw      256(%rdx), %zmm4,  %zmm4
    vpsubw      320(%rdx), %zmm5,  %zmm5
    vpsubw      384(%rdx), %zmm6,  %zmm6
    vpsubw      448(%rdx), %zmm7,  %zmm7
    vpsubw      512(%rdx), %zmm8,  %zmm8
    vpsubw      576(%rdx), %zmm9,  %zmm9
    vpsubw      640(%rdx), %zmm10, %zmm10
    vpsubw      704(%rdx), %zmm11, %zmm11
    vpsubw      768(%rdx), %zmm12, %zmm12
    vpsubw      832(%rdx), %zmm13, %zmm13
    vpsubw      896(%rdx), %zmm14, %zmm14
    vpsubw      960(%rdx), %zmm15, %zmm15
    cmpq        %r12, %rcx
    jb          .Lch512_sub16

.Lch512_store16:
    vmovdqu64   %zmm0,  0(%rax)
    vmovdqu64   %zmm1,  64(%rax)
    vmovdqu64   %zmm2,  128(%rax)
    vmovdqu64   %zmm3,  192(%rax)
    vmovdqu64   %zmm4,  256(%rax)
    vmovdqu64   %zmm5,  320(%rax)
    vmovdqu64   %zmm6,  384(%rax)
    vmovdqu64   %zmm7,  448(%rax)
    vmovdqu64   %zmm8,  512(%rax)
    vmovdqu64   %zmm9,  576(%rax)
    vmovdqu64   %zmm10, 640(%rax)
    vmovdqu64   %zmm11, 704(%rax)
    vmovdqu64   %zmm12, 768(%rax)
    vmovdqu64   %zmm13, 832(%rax)
    vmovdqu64   %zmm14, 896(%rax)
    vmovdqu64   %zmm15, 960(%rax)

    addq        $1024, %rsi
    leaq        1024(%rsi), %rax
    cmpq        %r9, %rax
    jbe         .Lch512_outer16

.Lch512_tail512:
    cmpq        %r9, %rsi
    jae         .Lch512_done

    leaq        (%r8,%rsi), %rax
    vmovdqu64   0(%rax),   %zmm0
    vmovdqu64   64(%rax),  %zmm1
    vmovdqu64   128(%rax), %zmm2
    vmovdqu64   192(%rax), %zmm3
    vmovdqu64   256(%rax), %zmm4
    vmovdqu64   320(%rax), %zmm5
    vmovdqu64   384(%rax), %zmm6
    vmovdqu64   448(%rax), %zmm7

    movq        %r10, %rcx
    cmpq        %r11, %rcx
    jae         .Lch512_sub8_check
.balign 32
.Lch512_add8:
    movq        (%rcx), %rdx
    addq        $8, %rcx
    addq        %rsi, %rdx
    vpaddw      0(%rdx),   %zmm0, %zmm0
    vpaddw      64(%rdx),  %zmm1, %zmm1
    vpaddw      128(%rdx), %zmm2, %zmm2
    vpaddw      192(%rdx), %zmm3, %zmm3
    vpaddw      256(%rdx), %zmm4, %zmm4
    vpaddw      320(%rdx), %zmm5, %zmm5
    vpaddw      384(%rdx), %zmm6, %zmm6
    vpaddw      448(%rdx), %zmm7, %zmm7
    cmpq        %r11, %rcx
    jb          .Lch512_add8

.Lch512_sub8_check:
    movq        %rbx, %rcx
    cmpq        %r12, %rcx
    jae         .Lch512_store8
.balign 32
.Lch512_sub8:
    movq        (%rcx), %rdx
    addq        $8, %rcx
    addq        %rsi, %rdx
    vpsubw      0(%rdx),   %zmm0, %zmm0
    vpsubw      64(%rdx),  %zmm1, %zmm1
    vpsubw      128(%rdx), %zmm2, %zmm2
    vpsubw      192(%rdx), %zmm3, %zmm3
    vpsubw      256(%rdx), %zmm4, %zmm4
    vpsubw      320(%rdx), %zmm5, %zmm5
    vpsubw      384(%rdx), %zmm6, %zmm6
    vpsubw      448(%rdx), %zmm7, %zmm7
    cmpq        %r12, %rcx
    jb          .Lch512_sub8

.Lch512_store8:
    vmovdqu64   %zmm0, 0(%rax)
    vmovdqu64   %zmm1, 64(%rax)
    vmovdqu64   %zmm2, 128(%rax)
    vmovdqu64   %zmm3, 192(%rax)
    vmovdqu64   %zmm4, 256(%rax)
    vmovdqu64   %zmm5, 320(%rax)
    vmovdqu64   %zmm6, 384(%rax)
    vmovdqu64   %zmm7, 448(%rax)
    jmp         .Lch512_done

    /* ---------------------------------------------------------------------
     * Fast 4-bucket 64-byte-aligned path for width == 8 (tot_bytes == 4096).
     * Stack layout (64-byte aligned, 4224 bytes):
     *   0..63:      saved zmm15 accumulator
     *   64..95:     add_cnt[0..3] (4 x uint64_t)
     *   96..127:    sub_cnt[0..3] (4 x uint64_t)
     *   128..639:   add_b0[0..63] (512 B)
     *   640..1151:  add_b1[0..63] (512 B)
     *   1152..1663: add_b2[0..63] (512 B)
     *   1664..2175: add_b3[0..63] (512 B)
     *   2176..2687: sub_b0[0..63] (512 B)
     *   2688..3199: sub_b1[0..63] (512 B)
     *   3200..3711: sub_b2[0..63] (512 B)
     *   3712..4223: sub_b3[0..63] (512 B)
     * ---------------------------------------------------------------------
     */
.Lch512_w8_aligned:
    andq        $-64, %rsp
    subq        $4224, %rsp

    /* Zero 8 bucket counts (64 bytes at [rsp+64]). */
    vmovdqa64   %zmm16, 64(%rsp)

    /* Partition ptr_add[0..n_add-1] by k = (ptr >> 4) & 3. */
    xorq        %rcx, %rcx
    cmpq        %r11, %rcx
    jae         .Lw8_part_sub
.Lw8_part_add_loop:
    movq        (%r10,%rcx,8), %rax         /* ptr */
    movq        %rax, %rdx
    andq        $-64, %rax                  /* base_64 */
    shrq        $4, %rdx
    andq        $3, %rdx                    /* k in 0..3 */
    movq        64(%rsp,%rdx,8), %r13       /* cnt = add_cnt[k] */
    leaq        1(%r13), %r14
    movq        %r14, 64(%rsp,%rdx,8)
    shlq        $9, %rdx                    /* k * 512 */
    leaq        128(%rsp,%rdx), %r15
    movq        %rax, (%r15,%r13,8)
    incq        %rcx
    cmpq        %r11, %rcx
    jb          .Lw8_part_add_loop

.Lw8_part_sub:
    xorq        %rcx, %rcx
    cmpq        %r12, %rcx
    jae         .Lw8_passes
.Lw8_part_sub_loop:
    movq        (%rbx,%rcx,8), %rax
    movq        %rax, %rdx
    andq        $-64, %rax
    shrq        $4, %rdx
    andq        $3, %rdx
    movq        96(%rsp,%rdx,8), %r13
    leaq        1(%r13), %r14
    movq        %r14, 96(%rsp,%rdx,8)
    shlq        $9, %rdx
    leaq        2176(%rsp,%rdx), %r15
    movq        %rax, (%r15,%r13,8)
    incq        %rcx
    cmpq        %r12, %rcx
    jb          .Lw8_part_sub_loop

.Lw8_passes:
    xorq        %rsi, %rsi                  /* byte offset: 0, 1024, 2048, 3072 */

.balign 32
.Lw8_outer:
    leaq        (%r8,%rsi), %rax
    vmovdqu64   0(%rax),   %zmm0
    vmovdqu64   64(%rax),  %zmm1
    vmovdqu64   128(%rax), %zmm2
    vmovdqu64   192(%rax), %zmm3
    vmovdqu64   256(%rax), %zmm4
    vmovdqu64   320(%rax), %zmm5
    vmovdqu64   384(%rax), %zmm6
    vmovdqu64   448(%rax), %zmm7
    vmovdqu64   512(%rax), %zmm8
    vmovdqu64   576(%rax), %zmm9
    vmovdqu64   640(%rax), %zmm10
    vmovdqu64   704(%rax), %zmm11
    vmovdqu64   768(%rax), %zmm12
    vmovdqu64   832(%rax), %zmm13
    vmovdqu64   896(%rax), %zmm14
    vmovdqu64   960(%rax), %zmm15

    /* Bucket 0 (64-byte aligned, shift = 0): directly into zmm0..zmm15. */
    movq        64(%rsp), %rcx
    testq       %rcx, %rcx
    jz          .Lw8_b0_sub
    leaq        128(%rsp), %r14
    leaq        (%r14,%rcx,8), %r15
.balign 32
.Lw8_b0_add_loop:
    movq        (%r14), %r13
    addq        $8, %r14
    addq        %rsi, %r13
    vpaddw      0(%r13),   %zmm0,  %zmm0
    vpaddw      64(%r13),  %zmm1,  %zmm1
    vpaddw      128(%r13), %zmm2,  %zmm2
    vpaddw      192(%r13), %zmm3,  %zmm3
    vpaddw      256(%r13), %zmm4,  %zmm4
    vpaddw      320(%r13), %zmm5,  %zmm5
    vpaddw      384(%r13), %zmm6,  %zmm6
    vpaddw      448(%r13), %zmm7,  %zmm7
    vpaddw      512(%r13), %zmm8,  %zmm8
    vpaddw      576(%r13), %zmm9,  %zmm9
    vpaddw      640(%r13), %zmm10, %zmm10
    vpaddw      704(%r13), %zmm11, %zmm11
    vpaddw      768(%r13), %zmm12, %zmm12
    vpaddw      832(%r13), %zmm13, %zmm13
    vpaddw      896(%r13), %zmm14, %zmm14
    vpaddw      960(%r13), %zmm15, %zmm15
    cmpq        %r15, %r14
    jb          .Lw8_b0_add_loop

.Lw8_b0_sub:
    movq        96(%rsp), %rcx
    testq       %rcx, %rcx
    jz          .Lw8_b123
    leaq        2176(%rsp), %r14
    leaq        (%r14,%rcx,8), %r15
.balign 32
.Lw8_b0_sub_loop:
    movq        (%r14), %r13
    addq        $8, %r14
    addq        %rsi, %r13
    vpsubw      0(%r13),   %zmm0,  %zmm0
    vpsubw      64(%r13),  %zmm1,  %zmm1
    vpsubw      128(%r13), %zmm2,  %zmm2
    vpsubw      192(%r13), %zmm3,  %zmm3
    vpsubw      256(%r13), %zmm4,  %zmm4
    vpsubw      320(%r13), %zmm5,  %zmm5
    vpsubw      384(%r13), %zmm6,  %zmm6
    vpsubw      448(%r13), %zmm7,  %zmm7
    vpsubw      512(%r13), %zmm8,  %zmm8
    vpsubw      576(%r13), %zmm9,  %zmm9
    vpsubw      640(%r13), %zmm10, %zmm10
    vpsubw      704(%r13), %zmm11, %zmm11
    vpsubw      768(%r13), %zmm12, %zmm12
    vpsubw      832(%r13), %zmm13, %zmm13
    vpsubw      896(%r13), %zmm14, %zmm14
    vpsubw      960(%r13), %zmm15, %zmm15
    cmpq        %r15, %r14
    jb          .Lw8_b0_sub_loop

.Lw8_b123:
    /* Spill only zmm15 to [rsp] so zmm15..zmm31 hold all 17 aligned ZMMs. */
    vmovdqa64   %zmm15, 0(%rsp)

    BUCKET17_ACC 640,  72, 2688, 104, 2, b1
    BUCKET17_ACC 1152, 80, 3200, 112, 4, b2
    BUCKET17_ACC 1664, 88, 3712, 120, 6, b3

    vmovdqa64   0(%rsp), %zmm15

    vmovdqu64   %zmm0,  0(%rax)
    vmovdqu64   %zmm1,  64(%rax)
    vmovdqu64   %zmm2,  128(%rax)
    vmovdqu64   %zmm3,  192(%rax)
    vmovdqu64   %zmm4,  256(%rax)
    vmovdqu64   %zmm5,  320(%rax)
    vmovdqu64   %zmm6,  384(%rax)
    vmovdqu64   %zmm7,  448(%rax)
    vmovdqu64   %zmm8,  512(%rax)
    vmovdqu64   %zmm9,  576(%rax)
    vmovdqu64   %zmm10, 640(%rax)
    vmovdqu64   %zmm11, 704(%rax)
    vmovdqu64   %zmm12, 768(%rax)
    vmovdqu64   %zmm13, 832(%rax)
    vmovdqu64   %zmm14, 896(%rax)
    vmovdqu64   %zmm15, 960(%rax)

    addq        $1024, %rsi
    cmpq        $4096, %rsi
    jb          .Lw8_outer

.Lch512_done:
    vzeroupper
    leaq        -40(%rbp), %rsp
    popq        %r15
    popq        %r14
    popq        %r13
    popq        %r12
    popq        %rbx
    popq        %rbp
    .cfi_def_cfa rsp, 8
    ret
    .cfi_endproc
.size tpc_chal_mul_acc_u16_avx512_asm, .-tpc_chal_mul_acc_u16_avx512_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX512F + AVX512BW */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
