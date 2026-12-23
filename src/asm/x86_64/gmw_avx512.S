/*
 * Hand-written x86-64 AVX-512BW assembly kernels for GMW AND-gate evaluation:
 *   - tpc_gmw_eval_and_p0_avx512_asm
 *   - tpc_gmw_eval_and_p1_avx512_asm
 *
 * Schedule summary:
 *   - eval_and_p0/p1 process 8 gates per iteration (2 ZMMs of MAC + 2 ZMMs
 *     of key + 8 bit bytes). All 8 output bits are computed in XMM registers
 *     using vpand + vpternlogq ($0x96), and all 4 AVX-512 opmasks (dm0/dm1,
 *     em0/em1) are built directly from the loaded d/e bytes via vpunpcklbw +
 *     vptestmb + kshiftrw, eliminating scalar byte extraction and mask-table
 *     lookups.
 *   - Bulk XOR remains inlined AVX-512 intrinsics in gmw.c (external call
 *     overhead exceeds any gain on 64-element L1 tiles).
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX512F__) && defined(__AVX512BW__) && defined(__AVX512VL__)

.section .rodata
.balign 16
.Lgmw_ones16:
    .byte 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1

.text

/* =========================================================================
 * void tpc_gmw_eval_and_p0_avx512_asm(const tpc_gmw_and_args_t *args)
 *   rdi = args:
 *     0: out_bit, 8: out_mac, 16: out_key, 24: d_open, 32: e_open,
 *     40: ta_bit, 48: ta_mac, 56: ta_key, 64: tb_bit, 72: tb_mac,
 *     80: tb_key, 88: tc_bit, 96: tc_mac, 104: tc_key, 112: n
 * =========================================================================
 */
.balign 32
.globl tpc_gmw_eval_and_p0_avx512_asm
.type tpc_gmw_eval_and_p0_avx512_asm, @function
tpc_gmw_eval_and_p0_avx512_asm:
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

    movq        112(%rdi), %rbx             /* rbx = n */
    movq        8(%rdi),   %r8              /* out_mac */
    movq        16(%rdi),  %r9              /* out_key */
    movq        48(%rdi),  %r10             /* ta_mac */
    movq        56(%rdi),  %r11             /* ta_key */
    movq        72(%rdi),  %r12             /* tb_mac */
    movq        80(%rdi),  %r13             /* tb_key */
    movq        96(%rdi),  %r14             /* tc_mac */
    movq        104(%rdi), %r15             /* tc_key */
    xorq        %rcx, %rcx                  /* i = 0 */

    cmpq        $8, %rbx
    jb          .Lp0_tail
    vmovdqa     .Lgmw_ones16(%rip), %xmm15
    leaq        -8(%rbx), %rbp              /* n - 8 */

.balign 32
.Lp0_loop8:
    /* Load 8 bytes each of d, e, ta_bit, tb_bit, tc_bit. */
    movq        24(%rdi), %rax              /* d_open */
    movq        32(%rdi), %rsi              /* e_open */
    vmovq       (%rax,%rcx), %xmm0          /* d[0..7] */
    vmovq       (%rsi,%rcx), %xmm1          /* e[0..7] */
    movq        40(%rdi), %rax              /* ta_bit */
    movq        64(%rdi), %rsi              /* tb_bit */
    vmovq       (%rax,%rcx), %xmm2          /* ta_bit[0..7] */
    vmovq       (%rsi,%rcx), %xmm3          /* tb_bit[0..7] */
    movq        88(%rdi), %rax              /* tc_bit */
    movq        0(%rdi),  %rsi              /* out_bit */
    vmovq       (%rax,%rcx), %xmm4          /* tc_bit[0..7] */

    /* out_bit = tc ^ (d & (tb ^ e)) ^ (e & ta). */
    vpxor       %xmm1, %xmm3, %xmm5         /* tb ^ e */
    vpand       %xmm0, %xmm5, %xmm5         /* d & (tb ^ e) */
    vpand       %xmm1, %xmm2, %xmm6         /* e & ta */
    vpternlogq  $0x96, %xmm5, %xmm6, %xmm4
    vmovq       %xmm4, (%rsi,%rcx)

    /* Build 4 opmasks k1/k3 (d) and k2/k4 (e) for 8 gates. */
    vpunpcklbw  %xmm0, %xmm0, %xmm5
    vpunpcklbw  %xmm1, %xmm1, %xmm6
    vptestmb    %xmm15, %xmm5, %k1
    vptestmb    %xmm15, %xmm6, %k2
    kshiftrw    $8, %k1, %k3
    kshiftrw    $8, %k2, %k4

    movq        %rcx, %rdx
    shlq        $4, %rdx                    /* byte offset = 16 * i */

    /* Load tc_mac and tc_key for 8 gates (2 ZMMs each). */
    vmovdqu64   0(%r14,%rdx),  %zmm8
    vmovdqu64   64(%r14,%rdx), %zmm9
    vmovdqu64   0(%r15,%rdx),  %zmm10
    vmovdqu64   64(%r15,%rdx), %zmm11

    /* Apply masked XORs from tb_mac/ta_mac and tb_key/ta_key. */
    vpxorq      0(%r12,%rdx),  %zmm8,  %zmm8{%k1}
    vpxorq      64(%r12,%rdx), %zmm9,  %zmm9{%k3}
    vpxorq      0(%r13,%rdx),  %zmm10, %zmm10{%k1}
    vpxorq      64(%r13,%rdx), %zmm11, %zmm11{%k3}

    vpxorq      0(%r10,%rdx),  %zmm8,  %zmm8{%k2}
    vpxorq      64(%r10,%rdx), %zmm9,  %zmm9{%k4}
    vpxorq      0(%r11,%rdx),  %zmm10, %zmm10{%k2}
    vpxorq      64(%r11,%rdx), %zmm11, %zmm11{%k4}

    vmovdqu64   %zmm8,  0(%r8,%rdx)
    vmovdqu64   %zmm9,  64(%r8,%rdx)
    vmovdqu64   %zmm10, 0(%r9,%rdx)
    vmovdqu64   %zmm11, 64(%r9,%rdx)

    addq        $8, %rcx
    cmpq        %rbp, %rcx
    jbe         .Lp0_loop8

.Lp0_tail:
    cmpq        %rbx, %rcx
    jae         .Lp0_done
.Lp0_tail_loop:
    movq        24(%rdi), %rax
    movzbl      (%rax,%rcx), %edx           /* d */
    movq        32(%rdi), %rax
    movzbl      (%rax,%rcx), %esi           /* e */
    movq        64(%rdi), %rax
    movzbl      (%rax,%rcx), %ebp           /* tb_bit */
    xorl        %esi, %ebp                  /* tb ^ e */
    andl        %edx, %ebp                  /* d & (tb ^ e) */
    movq        40(%rdi), %rax
    movzbl      (%rax,%rcx), %eax           /* ta_bit */
    andl        %esi, %eax                  /* e & ta */
    xorl        %eax, %ebp
    movq        88(%rdi), %rax
    xorb        (%rax,%rcx), %bpl           /* ^ tc_bit */
    movq        0(%rdi),  %rax
    movb        %bpl, (%rax,%rcx)

    negq        %rdx                        /* dm */
    negq        %rsi                        /* em */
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
    vmovdqu     (%r14,%rax), %xmm4
    vpternlogq  $0x96, %xmm2, %xmm3, %xmm4
    vmovdqu     %xmm4, (%r8,%rax)

    vmovdqu     (%r13,%rax), %xmm2
    vmovdqu     (%r11,%rax), %xmm3
    vpand       %xmm0, %xmm2, %xmm2
    vpand       %xmm1, %xmm3, %xmm3
    vmovdqu     (%r15,%rax), %xmm4
    vpternlogq  $0x96, %xmm2, %xmm3, %xmm4
    vmovdqu     %xmm4, (%r9,%rax)

    incq        %rcx
    cmpq        %rbx, %rcx
    jb          .Lp0_tail_loop

.Lp0_done:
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
.size tpc_gmw_eval_and_p0_avx512_asm, .-tpc_gmw_eval_and_p0_avx512_asm

/* =========================================================================
 * void tpc_gmw_eval_and_p1_avx512_asm(const tpc_gmw_and_args_t *args)
 *   Same as p0, plus delta at offset 120:
 *     out_bit = tc ^ (d & tb) ^ (e & ta)
 *     out_key ^= (d & e) ? delta : 0
 * =========================================================================
 */
.balign 32
.globl tpc_gmw_eval_and_p1_avx512_asm
.type tpc_gmw_eval_and_p1_avx512_asm, @function
tpc_gmw_eval_and_p1_avx512_asm:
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

    movq        112(%rdi), %rbx             /* rbx = n */
    vbroadcasti32x4 120(%rdi), %zmm14       /* zmm14 = d4 */
    movq        8(%rdi),   %r8              /* out_mac */
    movq        16(%rdi),  %r9              /* out_key */
    movq        48(%rdi),  %r10             /* ta_mac */
    movq        56(%rdi),  %r11             /* ta_key */
    movq        72(%rdi),  %r12             /* tb_mac */
    movq        80(%rdi),  %r13             /* tb_key */
    movq        96(%rdi),  %r14             /* tc_mac */
    movq        104(%rdi), %r15             /* tc_key */
    xorq        %rcx, %rcx

    cmpq        $8, %rbx
    jb          .Lp1_tail
    vmovdqa     .Lgmw_ones16(%rip), %xmm15
    leaq        -8(%rbx), %rbp

.balign 32
.Lp1_loop8:
    movq        24(%rdi), %rax
    movq        32(%rdi), %rsi
    vmovq       (%rax,%rcx), %xmm0          /* d[0..7] */
    vmovq       (%rsi,%rcx), %xmm1          /* e[0..7] */
    movq        40(%rdi), %rax
    movq        64(%rdi), %rsi
    vmovq       (%rax,%rcx), %xmm2          /* ta_bit[0..7] */
    vmovq       (%rsi,%rcx), %xmm3          /* tb_bit[0..7] */
    movq        88(%rdi), %rax
    movq        0(%rdi),  %rsi
    vmovq       (%rax,%rcx), %xmm4          /* tc_bit[0..7] */

    /* out_bit = tc ^ (d & tb) ^ (e & ta). */
    vpand       %xmm0, %xmm3, %xmm5
    vpand       %xmm1, %xmm2, %xmm6
    vpternlogq  $0x96, %xmm5, %xmm6, %xmm4
    vmovq       %xmm4, (%rsi,%rcx)

    /* Build opmasks k1/k3 (d), k2/k4 (e), k5/k6 (d & e). */
    vpunpcklbw  %xmm0, %xmm0, %xmm5
    vpunpcklbw  %xmm1, %xmm1, %xmm6
    vptestmb    %xmm15, %xmm5, %k1
    vptestmb    %xmm15, %xmm6, %k2
    kandw       %k1, %k2, %k5
    kshiftrw    $8, %k1, %k3
    kshiftrw    $8, %k2, %k4
    kshiftrw    $8, %k5, %k6

    movq        %rcx, %rdx
    shlq        $4, %rdx

    vmovdqu64   0(%r14,%rdx),  %zmm8
    vmovdqu64   64(%r14,%rdx), %zmm9
    vmovdqu64   0(%r15,%rdx),  %zmm10
    vmovdqu64   64(%r15,%rdx), %zmm11

    vpxorq      0(%r12,%rdx),  %zmm8,  %zmm8{%k1}
    vpxorq      64(%r12,%rdx), %zmm9,  %zmm9{%k3}
    vpxorq      0(%r13,%rdx),  %zmm10, %zmm10{%k1}
    vpxorq      64(%r13,%rdx), %zmm11, %zmm11{%k3}

    vpxorq      0(%r10,%rdx),  %zmm8,  %zmm8{%k2}
    vpxorq      64(%r10,%rdx), %zmm9,  %zmm9{%k4}
    vpxorq      0(%r11,%rdx),  %zmm10, %zmm10{%k2}
    vpxorq      64(%r11,%rdx), %zmm11, %zmm11{%k4}

    vpxorq      %zmm14, %zmm10, %zmm10{%k5}
    vpxorq      %zmm14, %zmm11, %zmm11{%k6}

    vmovdqu64   %zmm8,  0(%r8,%rdx)
    vmovdqu64   %zmm9,  64(%r8,%rdx)
    vmovdqu64   %zmm10, 0(%r9,%rdx)
    vmovdqu64   %zmm11, 64(%r9,%rdx)

    addq        $8, %rcx
    cmpq        %rbp, %rcx
    jbe         .Lp1_loop8

.Lp1_tail:
    cmpq        %rbx, %rcx
    jae         .Lp1_done
.Lp1_tail_loop:
    movq        24(%rdi), %rax
    movzbl      (%rax,%rcx), %edx           /* d */
    movq        32(%rdi), %rax
    movzbl      (%rax,%rcx), %esi           /* e */
    movq        64(%rdi), %rax
    movzbl      (%rax,%rcx), %ebp           /* tb_bit */
    andl        %edx, %ebp                  /* d & tb */
    movq        40(%rdi), %rax
    movzbl      (%rax,%rcx), %eax           /* ta_bit */
    andl        %esi, %eax                  /* e & ta */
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
    vpand       %xmm0, %xmm1, %xmm5         /* dem */
    vpand       %xmm14, %xmm5, %xmm5        /* dem & delta */
    movq        %rcx, %rax
    shlq        $4, %rax
    vmovdqu     (%r12,%rax), %xmm2
    vmovdqu     (%r10,%rax), %xmm3
    vpand       %xmm0, %xmm2, %xmm2
    vpand       %xmm1, %xmm3, %xmm3
    vmovdqu     (%r14,%rax), %xmm4
    vpternlogq  $0x96, %xmm2, %xmm3, %xmm4
    vmovdqu     %xmm4, (%r8,%rax)

    vmovdqu     (%r13,%rax), %xmm2
    vmovdqu     (%r11,%rax), %xmm3
    vpand       %xmm0, %xmm2, %xmm2
    vpand       %xmm1, %xmm3, %xmm3
    vmovdqu     (%r15,%rax), %xmm4
    vpternlogq  $0x96, %xmm2, %xmm3, %xmm4
    vpxor       %xmm5, %xmm4, %xmm4
    vmovdqu     %xmm4, (%r9,%rax)

    incq        %rcx
    cmpq        %rbx, %rcx
    jb          .Lp1_tail_loop

.Lp1_done:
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
.size tpc_gmw_eval_and_p1_avx512_asm, .-tpc_gmw_eval_and_p1_avx512_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX512F + AVX512BW + AVX512VL */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
