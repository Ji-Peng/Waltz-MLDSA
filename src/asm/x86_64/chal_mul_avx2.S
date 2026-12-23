/*
 * Hand-written x86-64 AVX2 assembly kernel for the sparse challenge
 * negacyclic product accumulation `tpc_chal_mul_acc_u16` (width <= 8,
 * tot = 256 * width, used on x86-64 CPUs without AVX-512BW):
 *   - tpc_chal_mul_acc_u16_avx2_asm
 *
 * Schedule summary:
 *   - Uses ALL 16 YMM registers (ymm0..ymm15) as accumulators (256 u16s =
 *     512 bytes per outer pass) because memory-operand vpaddw / vpsubw
 *     require no temporary vector register.
 *   - Processes w=1 (tot=256) in a single pass and w=8 (tot=2048) in 8
 *     passes instead of 32 (4x lower pointer-chasing and branch overhead
 *     than the 4-YMM intrinsics loop).
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX2__)

.text

/* =========================================================================
 * void tpc_chal_mul_acc_u16_avx2_asm(const tpc_chal_u16_args_t *args)
 *   rdi = args:
 *     0: acc, 8: in, 16: in2, 24: tot (multiple of 256),
 *     32: ptr_add, 40: n_add, 48: ptr_sub, 56: n_sub
 * =========================================================================
 */
.balign 32
.globl tpc_chal_mul_acc_u16_avx2_asm
.type tpc_chal_mul_acc_u16_avx2_asm, @function
tpc_chal_mul_acc_u16_avx2_asm:
    .cfi_startproc
    pushq       %rbx
    .cfi_def_cfa_offset 16
    .cfi_offset rbx, -16
    pushq       %r12
    .cfi_def_cfa_offset 24
    .cfi_offset r12, -24

    movq        0(%rdi),  %r8               /* r8  = acc */
    movq        8(%rdi),  %rsi              /* rsi = in */
    movq        16(%rdi), %rdx              /* rdx = in2 */
    movq        24(%rdi), %r9               /* r9  = tot (u16s) */
    shlq        $1, %r9                     /* r9  = tot_bytes (mult of 512) */
    leaq        (%rdx,%r9), %rcx            /* rcx = in2 + tot */

    /* Build doubled negacyclic buffer in2: 4x YMM (128 B) per iteration. */
    vpxor       %xmm8, %xmm8, %xmm8
    xorq        %rax, %rax
.balign 32
.Lch256_neg_loop:
    vmovdqu     0(%rsi,%rax),  %ymm0
    vmovdqu     32(%rsi,%rax), %ymm1
    vmovdqu     64(%rsi,%rax), %ymm2
    vmovdqu     96(%rsi,%rax), %ymm3
    vpsubw      %ymm0, %ymm8, %ymm4
    vpsubw      %ymm1, %ymm8, %ymm5
    vpsubw      %ymm2, %ymm8, %ymm6
    vpsubw      %ymm3, %ymm8, %ymm7
    vmovdqa     %ymm4, 0(%rdx,%rax)
    vmovdqa     %ymm5, 32(%rdx,%rax)
    vmovdqa     %ymm6, 64(%rdx,%rax)
    vmovdqa     %ymm7, 96(%rdx,%rax)
    vmovdqa     %ymm0, 0(%rcx,%rax)
    vmovdqa     %ymm1, 32(%rcx,%rax)
    vmovdqa     %ymm2, 64(%rcx,%rax)
    vmovdqa     %ymm3, 96(%rcx,%rax)
    addq        $128, %rax
    cmpq        %r9, %rax
    jb          .Lch256_neg_loop

    movq        32(%rdi), %r10              /* r10 = ptr_add */
    movq        40(%rdi), %r11              /* r11 = n_add */
    movq        48(%rdi), %rbx              /* rbx = ptr_sub */
    movq        56(%rdi), %r12              /* r12 = n_sub */
    leaq        (%r10,%r11,8), %r11         /* r11 = ptr_add_end */
    leaq        (%rbx,%r12,8), %r12         /* r12 = ptr_sub_end */

    xorq        %rsi, %rsi                  /* rsi = byte offset x*2 */

.balign 32
.Lch256_outer16:
    leaq        (%r8,%rsi), %rax
    vmovdqu     0(%rax),   %ymm0
    vmovdqu     32(%rax),  %ymm1
    vmovdqu     64(%rax),  %ymm2
    vmovdqu     96(%rax),  %ymm3
    vmovdqu     128(%rax), %ymm4
    vmovdqu     160(%rax), %ymm5
    vmovdqu     192(%rax), %ymm6
    vmovdqu     224(%rax), %ymm7
    vmovdqu     256(%rax), %ymm8
    vmovdqu     288(%rax), %ymm9
    vmovdqu     320(%rax), %ymm10
    vmovdqu     352(%rax), %ymm11
    vmovdqu     384(%rax), %ymm12
    vmovdqu     416(%rax), %ymm13
    vmovdqu     448(%rax), %ymm14
    vmovdqu     480(%rax), %ymm15

    movq        %r10, %rcx
    cmpq        %r11, %rcx
    jae         .Lch256_sub16_check
.balign 32
.Lch256_add16:
    movq        (%rcx), %rdx
    addq        $8, %rcx
    addq        %rsi, %rdx
    vpaddw      0(%rdx),   %ymm0,  %ymm0
    vpaddw      32(%rdx),  %ymm1,  %ymm1
    vpaddw      64(%rdx),  %ymm2,  %ymm2
    vpaddw      96(%rdx),  %ymm3,  %ymm3
    vpaddw      128(%rdx), %ymm4,  %ymm4
    vpaddw      160(%rdx), %ymm5,  %ymm5
    vpaddw      192(%rdx), %ymm6,  %ymm6
    vpaddw      224(%rdx), %ymm7,  %ymm7
    vpaddw      256(%rdx), %ymm8,  %ymm8
    vpaddw      288(%rdx), %ymm9,  %ymm9
    vpaddw      320(%rdx), %ymm10, %ymm10
    vpaddw      352(%rdx), %ymm11, %ymm11
    vpaddw      384(%rdx), %ymm12, %ymm12
    vpaddw      416(%rdx), %ymm13, %ymm13
    vpaddw      448(%rdx), %ymm14, %ymm14
    vpaddw      480(%rdx), %ymm15, %ymm15
    cmpq        %r11, %rcx
    jb          .Lch256_add16

.Lch256_sub16_check:
    movq        %rbx, %rcx
    cmpq        %r12, %rcx
    jae         .Lch256_store16
.balign 32
.Lch256_sub16:
    movq        (%rcx), %rdx
    addq        $8, %rcx
    addq        %rsi, %rdx
    vpsubw      0(%rdx),   %ymm0,  %ymm0
    vpsubw      32(%rdx),  %ymm1,  %ymm1
    vpsubw      64(%rdx),  %ymm2,  %ymm2
    vpsubw      96(%rdx),  %ymm3,  %ymm3
    vpsubw      128(%rdx), %ymm4,  %ymm4
    vpsubw      160(%rdx), %ymm5,  %ymm5
    vpsubw      192(%rdx), %ymm6,  %ymm6
    vpsubw      224(%rdx), %ymm7,  %ymm7
    vpsubw      256(%rdx), %ymm8,  %ymm8
    vpsubw      288(%rdx), %ymm9,  %ymm9
    vpsubw      320(%rdx), %ymm10, %ymm10
    vpsubw      352(%rdx), %ymm11, %ymm11
    vpsubw      384(%rdx), %ymm12, %ymm12
    vpsubw      416(%rdx), %ymm13, %ymm13
    vpsubw      448(%rdx), %ymm14, %ymm14
    vpsubw      480(%rdx), %ymm15, %ymm15
    cmpq        %r12, %rcx
    jb          .Lch256_sub16

.Lch256_store16:
    vmovdqu     %ymm0,  0(%rax)
    vmovdqu     %ymm1,  32(%rax)
    vmovdqu     %ymm2,  64(%rax)
    vmovdqu     %ymm3,  96(%rax)
    vmovdqu     %ymm4,  128(%rax)
    vmovdqu     %ymm5,  160(%rax)
    vmovdqu     %ymm6,  192(%rax)
    vmovdqu     %ymm7,  224(%rax)
    vmovdqu     %ymm8,  256(%rax)
    vmovdqu     %ymm9,  288(%rax)
    vmovdqu     %ymm10, 320(%rax)
    vmovdqu     %ymm11, 352(%rax)
    vmovdqu     %ymm12, 384(%rax)
    vmovdqu     %ymm13, 416(%rax)
    vmovdqu     %ymm14, 448(%rax)
    vmovdqu     %ymm15, 480(%rax)

    addq        $512, %rsi
    cmpq        %r9, %rsi
    jb          .Lch256_outer16

    vzeroupper
    popq        %r12
    .cfi_def_cfa_offset 16
    popq        %rbx
    .cfi_def_cfa_offset 8
    ret
    .cfi_endproc
.size tpc_chal_mul_acc_u16_avx2_asm, .-tpc_chal_mul_acc_u16_avx2_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX2 && !AVX512BW */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
