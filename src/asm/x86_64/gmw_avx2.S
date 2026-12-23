/*
 * Hand-written x86-64 AVX2 assembly kernels for GMW AND-gate evaluation
 * (used on x86-64 CPUs without AVX-512BW):
 *   - tpc_gmw_eval_and_p0_avx2_asm
 *   - tpc_gmw_eval_and_p1_avx2_asm
 *
 * Schedule summary:
 *   - eval_and_p0/p1 vectorize 8 gates per iteration (4 YMMs of MAC + 4
 *     YMMs of key + 8 bit bytes), replacing the scalar fallback on AVX2.
 *     Eight 0/1 mask bytes are negated into 0x00/0xFF via vpsubb, duplicated
 *     across both 128-bit lanes, and expanded to 4 YMM masks via 4 vpshufb
 *     instructions.
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX2__)

.section .rodata
.balign 32
.Lshuf01:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
    .byte 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
.Lshuf23:
    .byte 2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2
    .byte 3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3
.Lshuf45:
    .byte 4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4
    .byte 5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5
.Lshuf67:
    .byte 6,6,6,6,6,6,6,6,6,6,6,6,6,6,6,6
    .byte 7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7

.text

/* Process 2 gates (1 YMM at byte offset `off`) for P0 using dm in ymm10, em in ymm11. */
.macro GMW_AND_P0_YMM2 off, shuf_sym
    vpshufb     \shuf_sym(%rip), %ymm0, %ymm10  /* dm */
    vpshufb     \shuf_sym(%rip), %ymm1, %ymm11  /* em */
    vmovdqu     \off(%r12,%rdx), %ymm12         /* tb_mac */
    vmovdqu     \off(%r10,%rdx), %ymm13         /* ta_mac */
    vpand       %ymm10, %ymm12, %ymm12
    vpand       %ymm11, %ymm13, %ymm13
    vpxor       \off(%r14,%rdx), %ymm12, %ymm12 /* tc_mac ^ (dm&tb_mac) */
    vpxor       %ymm13, %ymm12, %ymm12          /* ^ (em&ta_mac) */
    vmovdqu     %ymm12, \off(%r8,%rdx)

    vmovdqu     \off(%r13,%rdx), %ymm12         /* tb_key */
    vmovdqu     \off(%r11,%rdx), %ymm13         /* ta_key */
    vpand       %ymm10, %ymm12, %ymm12
    vpand       %ymm11, %ymm13, %ymm13
    vpxor       \off(%r15,%rdx), %ymm12, %ymm12
    vpxor       %ymm13, %ymm12, %ymm12
    vmovdqu     %ymm12, \off(%r9,%rdx)
.endm

/* Process 2 gates (1 YMM at byte offset `off`) for P1 (delta broadcast in ymm14). */
.macro GMW_AND_P1_YMM2 off, shuf_sym
    vpshufb     \shuf_sym(%rip), %ymm0, %ymm10  /* dm */
    vpshufb     \shuf_sym(%rip), %ymm1, %ymm11  /* em */
    vmovdqu     \off(%r12,%rdx), %ymm12
    vmovdqu     \off(%r10,%rdx), %ymm13
    vpand       %ymm10, %ymm12, %ymm12
    vpand       %ymm11, %ymm13, %ymm13
    vpxor       \off(%r14,%rdx), %ymm12, %ymm12
    vpxor       %ymm13, %ymm12, %ymm12
    vmovdqu     %ymm12, \off(%r8,%rdx)

    vpand       %ymm10, %ymm11, %ymm7           /* dem */
    vmovdqu     \off(%r13,%rdx), %ymm12
    vmovdqu     \off(%r11,%rdx), %ymm13
    vpand       %ymm14, %ymm7, %ymm7            /* dem & delta */
    vpand       %ymm10, %ymm12, %ymm12
    vpand       %ymm11, %ymm13, %ymm13
    vpxor       \off(%r15,%rdx), %ymm12, %ymm12
    vpxor       %ymm13, %ymm12, %ymm12
    vpxor       %ymm7,  %ymm12, %ymm12
    vmovdqu     %ymm12, \off(%r9,%rdx)
.endm

/* =========================================================================
 * void tpc_gmw_eval_and_p0_avx2_asm(const tpc_gmw_and_args_t *args)
 * =========================================================================
 */
.balign 32
.globl tpc_gmw_eval_and_p0_avx2_asm
.type tpc_gmw_eval_and_p0_avx2_asm, @function
tpc_gmw_eval_and_p0_avx2_asm:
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

    movq        112(%rdi), %rbx
    movq        8(%rdi),   %r8
    movq        16(%rdi),  %r9
    movq        48(%rdi),  %r10
    movq        56(%rdi),  %r11
    movq        72(%rdi),  %r12
    movq        80(%rdi),  %r13
    movq        96(%rdi),  %r14
    movq        104(%rdi), %r15
    xorq        %rcx, %rcx

    cmpq        $8, %rbx
    jb          .Lp0a2_tail
    vpxor       %xmm15, %xmm15, %xmm15
    leaq        -8(%rbx), %rbp

.balign 32
.Lp0a2_loop8:
    movq        24(%rdi), %rax
    movq        32(%rdi), %rsi
    vmovq       (%rax,%rcx), %xmm0          /* d[0..7] */
    vmovq       (%rsi,%rcx), %xmm1          /* e[0..7] */
    movq        40(%rdi), %rax
    movq        64(%rdi), %rsi
    vmovq       (%rax,%rcx), %xmm2          /* ta_bit */
    vmovq       (%rsi,%rcx), %xmm3          /* tb_bit */
    movq        88(%rdi), %rax
    movq        0(%rdi),  %rsi
    vmovq       (%rax,%rcx), %xmm4          /* tc_bit */

    vpxor       %xmm1, %xmm3, %xmm5
    vpand       %xmm0, %xmm5, %xmm5
    vpand       %xmm1, %xmm2, %xmm6
    vpxor       %xmm5, %xmm4, %xmm4
    vpxor       %xmm6, %xmm4, %xmm4
    vmovq       %xmm4, (%rsi,%rcx)

    /* Convert 0/1 bytes into 0x00/0xFF in both 128-bit lanes of ymm0, ymm1. */
    vpsubb      %xmm0, %xmm15, %xmm0
    vpsubb      %xmm1, %xmm15, %xmm1
    vinserti128 $1, %xmm0, %ymm0, %ymm0
    vinserti128 $1, %xmm1, %ymm1, %ymm1

    movq        %rcx, %rdx
    shlq        $4, %rdx

    GMW_AND_P0_YMM2 0,  .Lshuf01
    GMW_AND_P0_YMM2 32, .Lshuf23
    GMW_AND_P0_YMM2 64, .Lshuf45
    GMW_AND_P0_YMM2 96, .Lshuf67

    addq        $8, %rcx
    cmpq        %rbp, %rcx
    jbe         .Lp0a2_loop8

.Lp0a2_tail:
    cmpq        %rbx, %rcx
    jae         .Lp0a2_done
.Lp0a2_tail_loop:
    movq        24(%rdi), %rax
    movzbl      (%rax,%rcx), %edx
    movq        32(%rdi), %rax
    movzbl      (%rax,%rcx), %esi
    movq        64(%rdi), %rax
    movzbl      (%rax,%rcx), %ebp
    xorl        %esi, %ebp
    andl        %edx, %ebp
    movq        40(%rdi), %rax
    movzbl      (%rax,%rcx), %eax
    andl        %esi, %eax
    xorl        %eax, %ebp
    movq        88(%rdi), %rax
    xorb        (%rax,%rcx), %bpl
    movq        0(%rdi),  %rax
    movb        %bpl, (%rax,%rcx)

    negq        %rdx
    negq        %rsi
    vmovq       %rdx, %xmm0
    vmovq       %rsi, %xmm1
    vpunpcklqdq %xmm0, %xmm0, %xmm0
    vpunpcklqdq %xmm1, %xmm1, %xmm1
    movq        %rcx, %rax
    shlq        $4, %rax
    vmovdqu     (%r12,%rax), %xmm2
    vmovdqu     (%r10,%rax), %xmm3
    vpand       %xmm0, %xmm2, %xmm2
    vpand       %xmm1, %xmm3, %xmm3
    vpxor       (%r14,%rax), %xmm2, %xmm2
    vpxor       %xmm3, %xmm2, %xmm2
    vmovdqu     %xmm2, (%r8,%rax)

    vmovdqu     (%r13,%rax), %xmm2
    vmovdqu     (%r11,%rax), %xmm3
    vpand       %xmm0, %xmm2, %xmm2
    vpand       %xmm1, %xmm3, %xmm3
    vpxor       (%r15,%rax), %xmm2, %xmm2
    vpxor       %xmm3, %xmm2, %xmm2
    vmovdqu     %xmm2, (%r9,%rax)

    incq        %rcx
    cmpq        %rbx, %rcx
    jb          .Lp0a2_tail_loop

.Lp0a2_done:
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
.size tpc_gmw_eval_and_p0_avx2_asm, .-tpc_gmw_eval_and_p0_avx2_asm

/* =========================================================================
 * void tpc_gmw_eval_and_p1_avx2_asm(const tpc_gmw_and_args_t *args)
 * =========================================================================
 */
.balign 32
.globl tpc_gmw_eval_and_p1_avx2_asm
.type tpc_gmw_eval_and_p1_avx2_asm, @function
tpc_gmw_eval_and_p1_avx2_asm:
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

    movq        112(%rdi), %rbx
    vbroadcasti128 120(%rdi), %ymm14        /* ymm14 = (delta, delta) */
    movq        8(%rdi),   %r8
    movq        16(%rdi),  %r9
    movq        48(%rdi),  %r10
    movq        56(%rdi),  %r11
    movq        72(%rdi),  %r12
    movq        80(%rdi),  %r13
    movq        96(%rdi),  %r14
    movq        104(%rdi), %r15
    xorq        %rcx, %rcx

    cmpq        $8, %rbx
    jb          .Lp1a2_tail
    vpxor       %xmm15, %xmm15, %xmm15
    leaq        -8(%rbx), %rbp

.balign 32
.Lp1a2_loop8:
    movq        24(%rdi), %rax
    movq        32(%rdi), %rsi
    vmovq       (%rax,%rcx), %xmm0
    vmovq       (%rsi,%rcx), %xmm1
    movq        40(%rdi), %rax
    movq        64(%rdi), %rsi
    vmovq       (%rax,%rcx), %xmm2
    vmovq       (%rsi,%rcx), %xmm3
    movq        88(%rdi), %rax
    movq        0(%rdi),  %rsi
    vmovq       (%rax,%rcx), %xmm4

    vpand       %xmm0, %xmm3, %xmm5
    vpand       %xmm1, %xmm2, %xmm6
    vpxor       %xmm5, %xmm4, %xmm4
    vpxor       %xmm6, %xmm4, %xmm4
    vmovq       %xmm4, (%rsi,%rcx)

    vpsubb      %xmm0, %xmm15, %xmm0
    vpsubb      %xmm1, %xmm15, %xmm1
    vinserti128 $1, %xmm0, %ymm0, %ymm0
    vinserti128 $1, %xmm1, %ymm1, %ymm1

    movq        %rcx, %rdx
    shlq        $4, %rdx

    GMW_AND_P1_YMM2 0,  .Lshuf01
    GMW_AND_P1_YMM2 32, .Lshuf23
    GMW_AND_P1_YMM2 64, .Lshuf45
    GMW_AND_P1_YMM2 96, .Lshuf67

    addq        $8, %rcx
    cmpq        %rbp, %rcx
    jbe         .Lp1a2_loop8

.Lp1a2_tail:
    cmpq        %rbx, %rcx
    jae         .Lp1a2_done
.Lp1a2_tail_loop:
    movq        24(%rdi), %rax
    movzbl      (%rax,%rcx), %edx
    movq        32(%rdi), %rax
    movzbl      (%rax,%rcx), %esi
    movq        64(%rdi), %rax
    movzbl      (%rax,%rcx), %ebp
    andl        %edx, %ebp
    movq        40(%rdi), %rax
    movzbl      (%rax,%rcx), %eax
    andl        %esi, %eax
    xorl        %eax, %ebp
    movq        88(%rdi), %rax
    xorb        (%rax,%rcx), %bpl
    movq        0(%rdi),  %rax
    movb        %bpl, (%rax,%rcx)

    negq        %rdx
    negq        %rsi
    vmovq       %rdx, %xmm0
    vmovq       %rsi, %xmm1
    vpunpcklqdq %xmm0, %xmm0, %xmm0
    vpunpcklqdq %xmm1, %xmm1, %xmm1
    vpand       %xmm0, %xmm1, %xmm5
    vpand       %xmm14, %xmm5, %xmm5
    movq        %rcx, %rax
    shlq        $4, %rax
    vmovdqu     (%r12,%rax), %xmm2
    vmovdqu     (%r10,%rax), %xmm3
    vpand       %xmm0, %xmm2, %xmm2
    vpand       %xmm1, %xmm3, %xmm3
    vpxor       (%r14,%rax), %xmm2, %xmm2
    vpxor       %xmm3, %xmm2, %xmm2
    vmovdqu     %xmm2, (%r8,%rax)

    vmovdqu     (%r13,%rax), %xmm2
    vmovdqu     (%r11,%rax), %xmm3
    vpand       %xmm0, %xmm2, %xmm2
    vpand       %xmm1, %xmm3, %xmm3
    vpxor       (%r15,%rax), %xmm2, %xmm2
    vpxor       %xmm3, %xmm2, %xmm2
    vpxor       %xmm5, %xmm2, %xmm2
    vmovdqu     %xmm2, (%r9,%rax)

    incq        %rcx
    cmpq        %rbx, %rcx
    jb          .Lp1a2_tail_loop

.Lp1a2_done:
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
.size tpc_gmw_eval_and_p1_avx2_asm, .-tpc_gmw_eval_and_p1_avx2_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX2 && !AVX512BW */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
