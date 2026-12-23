/*
 * Hand-written x86-64 AVX + PCLMULQDQ assembly kernels for F68
 * multiply-accumulate and table-gate row checks (for x86-64 without
 * AVX-512 VPCLMULQDQ):
 *   - tpc_f68_mul_acc_batch_pclmul_asm
 *   - tpc_f68_row_checks_dot_pclmul_asm
 *
 * Schedule summary:
 *   - Vectorizes trunc68 and masked delta XOR completely in XMM registers,
 *     eliminating the GP<->XMM transfers of the scalar-packed intrinsics
 *     fallback.
 *   - Precomputes Karatsuba half-XORs cx[0..l-1] onto an aligned L1 stack
 *     frame and consumes cv[j] and cx[j] via micro-fused memory-operand
 *     vpclmulqdq.
 *   - Interleaves S (sc) and Y (sigma) products across 6 independent
 *     vpclmulqdq ops per column into pinned accumulators xmm0..xmm5.
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX__) && defined(__PCLMUL__)

.section .rodata
.balign 16
.Lf68_mask68_pcl:
    .quad 0xFFFFFFFFFFFFFFFF
    .quad 0x000000000000000F

.text

.macro F68_REDUCE_GP_PCL w0, w1, w2, tmp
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

/* =========================================================================
 * void tpc_f68_mul_acc_batch_pclmul_asm(tpc_f68_acc_t *acc,
 *                                       const tpc_gf_t *a,
 *                                       const tpc_gf_t *b, size_t n)
 *   rdi = acc, rsi = a, rdx = b, rcx = n
 * =========================================================================
 */
.balign 32
.globl tpc_f68_mul_acc_batch_pclmul_asm
.type tpc_f68_mul_acc_batch_pclmul_asm, @function
tpc_f68_mul_acc_batch_pclmul_asm:
    .cfi_startproc
    testq       %rcx, %rcx
    jz          .Lf68p_ret

    vpxor       %xmm0, %xmm0, %xmm0         /* slo0 */
    vpxor       %xmm1, %xmm1, %xmm1         /* shi0 */
    vpxor       %xmm2, %xmm2, %xmm2         /* ssum0 */
    vpxor       %xmm3, %xmm3, %xmm3         /* slo1 */
    vpxor       %xmm4, %xmm4, %xmm4         /* shi1 */
    vpxor       %xmm5, %xmm5, %xmm5         /* ssum1 */

    cmpq        $2, %rcx
    jb          .Lf68p_tail1

.balign 32
.Lf68p_loop2:
    vmovdqu     0(%rsi),  %xmm6
    vmovdqu     0(%rdx),  %xmm7
    vmovdqu     16(%rsi), %xmm8
    vmovdqu     16(%rdx), %xmm9

    vpsrldq     $8, %xmm6, %xmm10
    vpsrldq     $8, %xmm7, %xmm11
    vpsrldq     $8, %xmm8, %xmm12
    vpsrldq     $8, %xmm9, %xmm13

    vpclmulqdq  $0x00, %xmm7, %xmm6, %xmm14
    vpclmulqdq  $0x00, %xmm9, %xmm8, %xmm15
    vpxor       %xmm14, %xmm0, %xmm0
    vpxor       %xmm15, %xmm3, %xmm3

    vpclmulqdq  $0x11, %xmm7, %xmm6, %xmm14
    vpclmulqdq  $0x11, %xmm9, %xmm8, %xmm15
    vpxor       %xmm6, %xmm10, %xmm10
    vpxor       %xmm7, %xmm11, %xmm11
    vpxor       %xmm8, %xmm12, %xmm12
    vpxor       %xmm9, %xmm13, %xmm13
    vpxor       %xmm14, %xmm1, %xmm1
    vpxor       %xmm15, %xmm4, %xmm4

    vpclmulqdq  $0x00, %xmm11, %xmm10, %xmm14
    vpclmulqdq  $0x00, %xmm13, %xmm12, %xmm15
    vpxor       %xmm14, %xmm2, %xmm2
    vpxor       %xmm15, %xmm5, %xmm5

    addq        $32, %rsi
    addq        $32, %rdx
    subq        $2, %rcx
    cmpq        $2, %rcx
    jae         .Lf68p_loop2

.Lf68p_tail1:
    vpxor       %xmm3, %xmm0, %xmm0
    vpxor       %xmm4, %xmm1, %xmm1
    vpxor       %xmm5, %xmm2, %xmm2
    testq       %rcx, %rcx
    jz          .Lf68p_finish

    vmovdqu     (%rsi), %xmm6
    vmovdqu     (%rdx), %xmm7
    vpsrldq     $8, %xmm6, %xmm10
    vpsrldq     $8, %xmm7, %xmm11
    vpclmulqdq  $0x00, %xmm7, %xmm6, %xmm14
    vpclmulqdq  $0x11, %xmm7, %xmm6, %xmm15
    vpxor       %xmm6, %xmm10, %xmm10
    vpxor       %xmm7, %xmm11, %xmm11
    vpclmulqdq  $0x00, %xmm11, %xmm10, %xmm10
    vpxor       %xmm14, %xmm0, %xmm0
    vpxor       %xmm15, %xmm1, %xmm1
    vpxor       %xmm10, %xmm2, %xmm2

.Lf68p_finish:
    vpxor       %xmm0, %xmm2, %xmm2
    vpxor       %xmm1, %xmm2, %xmm2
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
.Lf68p_ret:
    ret
    .cfi_endproc
.size tpc_f68_mul_acc_batch_pclmul_asm, .-tpc_f68_mul_acc_batch_pclmul_asm

/* =========================================================================
 * void tpc_f68_row_checks_dot_pclmul_asm(const tpc_f68_row_dot_args_t *args)
 *   rdi = args (same struct layout as VPCLMUL version)
 * =========================================================================
 */
.balign 32
.globl tpc_f68_row_checks_dot_pclmul_asm
.type tpc_f68_row_checks_dot_pclmul_asm, @function
tpc_f68_row_checks_dot_pclmul_asm:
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
    /* Stack: 6 pushes -> rsp aligned to 8 mod 16; sub 520 -> 16-byte aligned.
     * [rsp + 0..511]: cx[0..31] (16 bytes each). */
    subq        $520, %rsp
    .cfi_def_cfa_offset 576

    movq        72(%rdi), %rbx              /* rbx = M */
    testq       %rbx, %rbx
    jz          .Lrdp_done

    movq        0(%rdi),  %rax
    vmovdqu     (%rax),   %xmm14            /* xmm14 = delta */
    vmovdqa     .Lf68_mask68_pcl(%rip), %xmm15

    movq        8(%rdi),  %rbp              /* rbp = chi */
    movl        80(%rdi), %r15d             /* r15d = l */
    movq        16(%rdi), %r8               /* r8  = scp */
    movq        24(%rdi), %r11              /* r11 = bp */
    movq        32(%rdi), %r9               /* r9  = mp */
    movq        40(%rdi), %r10              /* r10 = kp */
    movq        48(%rdi), %r12              /* r12 = S */
    movq        56(%rdi), %r13              /* r13 = Y */
    movq        64(%rdi), %r14              /* r14 = qpad */

    /* Precompute cx[0..l-1] onto aligned L1 stack. */
    xorl        %ecx, %ecx
.Lrdp_cx_loop:
    movq        %rcx, %rax
    shlq        $4, %rax
    vmovdqu     (%rbp,%rax), %xmm0
    vpsrldq     $8, %xmm0, %xmm1
    vpxor       %xmm0, %xmm1, %xmm1
    vmovdqa     %xmm1, (%rsp,%rax)
    incl        %ecx
    cmpl        %r15d, %ecx
    jb          .Lrdp_cx_loop

.balign 32
.Lrdp_row_loop:
    vpxor       %xmm0, %xmm0, %xmm0         /* zlo */
    vpxor       %xmm1, %xmm1, %xmm1         /* zhi */
    vpxor       %xmm2, %xmm2, %xmm2         /* zsum */
    vpxor       %xmm3, %xmm3, %xmm3         /* ylo */
    vpxor       %xmm4, %xmm4, %xmm4         /* yhi */
    vpxor       %xmm5, %xmm5, %xmm5         /* ysum */

    xorl        %ecx, %ecx                  /* col index j */

.balign 16
.Lrdp_col_loop:
    movq        %rcx, %rax
    shlq        $4, %rax

    /* Load sc, mac, key; build branchless 128-bit bit mask in xmm8. */
    vmovdqu     (%r8,%rax),  %xmm6          /* sc */
    vmovdqu     (%r9,%rax),  %xmm7          /* mac */
    vpxor       (%r10,%rax), %xmm7, %xmm7   /* mk = mac ^ key */

    movzbl      (%r11,%rcx), %edx
    andl        $1, %edx
    negq        %rdx                        /* 0 or -1 */
    vmovq       %rdx, %xmm8
    vpunpcklqdq %xmm8, %xmm8, %xmm8         /* 128-bit mask */
    vpand       %xmm14, %xmm8, %xmm8        /* mask & delta */
    vpxor       %xmm8, %xmm7, %xmm7         /* sigma */

    /* Vectorized trunc68 for both sc (xmm6) and sigma (xmm7). */
    vpsrldq     $8, %xmm6, %xmm8
    vpsrldq     $8, %xmm7, %xmm9
    vpsrlq      $1, %xmm6, %xmm6
    vpsrlq      $1, %xmm7, %xmm7
    vpsllq      $63, %xmm8, %xmm8
    vpsllq      $63, %xmm9, %xmm9
    vpor        %xmm8, %xmm6, %xmm6
    vpor        %xmm9, %xmm7, %xmm7
    vpand       %xmm15, %xmm6, %xmm6        /* scv */
    vpand       %xmm15, %xmm7, %xmm7        /* sbv */

    /* Karatsuba half-XORs for scv and sbv. */
    vpsrldq     $8, %xmm6, %xmm8
    vpsrldq     $8, %xmm7, %xmm9
    vpxor       %xmm6, %xmm8, %xmm8         /* scx */
    vpxor       %xmm7, %xmm9, %xmm9         /* sbx */

    /* 6 interleaved vpclmulqdq ops with memory operands cv[j] and cx[j]. */
    vpclmulqdq  $0x00, (%rbp,%rax), %xmm6, %xmm10
    vpclmulqdq  $0x00, (%rbp,%rax), %xmm7, %xmm11
    vpclmulqdq  $0x11, (%rbp,%rax), %xmm6, %xmm12
    vpclmulqdq  $0x11, (%rbp,%rax), %xmm7, %xmm13
    vpxor       %xmm10, %xmm0, %xmm0
    vpxor       %xmm11, %xmm3, %xmm3
    vpclmulqdq  $0x00, (%rsp,%rax), %xmm8, %xmm10
    vpclmulqdq  $0x00, (%rsp,%rax), %xmm9, %xmm11
    vpxor       %xmm12, %xmm1, %xmm1
    vpxor       %xmm13, %xmm4, %xmm4
    vpxor       %xmm10, %xmm2, %xmm2
    vpxor       %xmm11, %xmm5, %xmm5

    incl        %ecx
    cmpl        %r15d, %ecx
    jb          .Lrdp_col_loop

    /* Finish Karatsuba for S and Y. */
    vpxor       %xmm0, %xmm2, %xmm2
    vpxor       %xmm1, %xmm2, %xmm2
    vpxor       %xmm3, %xmm5, %xmm5
    vpxor       %xmm4, %xmm5, %xmm5
    vpslldq     $8, %xmm2, %xmm6
    vpslldq     $8, %xmm5, %xmm7
    vpsrldq     $8, %xmm2, %xmm2
    vpsrldq     $8, %xmm5, %xmm5
    vpxor       %xmm6, %xmm0, %xmm0         /* zL */
    vpxor       %xmm7, %xmm3, %xmm3         /* yL */
    vpxor       %xmm2, %xmm1, %xmm1         /* zH */
    vpxor       %xmm5, %xmm4, %xmm4         /* yH */

    vmovq       %xmm0, %rax
    vpextrq     $1, %xmm0, %rcx
    vmovq       %xmm1, %rdx
    F68_REDUCE_GP_PCL %rax, %rcx, %rdx, %rsi
    movq        %rax, 0(%r12)
    movq        %rcx, 8(%r12)

    vmovq       %xmm3, %rax
    vpextrq     $1, %xmm3, %rcx
    vmovq       %xmm4, %rdx
    F68_REDUCE_GP_PCL %rax, %rcx, %rdx, %rsi
    movq        %rax, 0(%r13)
    movq        %rcx, 8(%r13)
    xorq        %rax, 0(%r14)
    xorq        %rcx, 8(%r14)

    movq        %r15, %rax
    addq        %rax, %r11                  /* bp += l */
    shlq        $4, %rax
    addq        %rax, %r8                   /* scp += l */
    addq        %rax, %r9                   /* mp += l */
    addq        %rax, %r10                  /* kp += l */
    addq        $16, %r12
    addq        $16, %r13
    addq        $16, %r14
    decq        %rbx
    jnz         .Lrdp_row_loop

.Lrdp_done:
    addq        $520, %rsp
    .cfi_def_cfa_offset 56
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
.size tpc_f68_row_checks_dot_pclmul_asm, .-tpc_f68_row_checks_dot_pclmul_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX + PCLMUL && !VPCLMUL */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
