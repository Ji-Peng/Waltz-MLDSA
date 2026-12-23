/*
 * Hand-written x86-64 AVX + PCLMULQDQ assembly kernels for GF(2^128)
 * modulo x^128 + x^7 + x^2 + x + 1 (polynomial constant 0x87), used on
 * x86-64 CPUs without AVX-512 VPCLMULQDQ:
 *   - tpc_f128_horner_pclmul_asm
 *   - tpc_f128_mul_batch_pclmul_asm
 *   - tpc_f128_mul_add_batch_pclmul_asm
 *
 * Schedule summary:
 *   - Horner uses 16-element blocks (power table r^1..r^16 and their
 *     Karatsuba half-XORs rx[0..15] in a 16-byte-aligned L1 stack frame).
 *     Power setup uses interleaved 2-way doubling (r^2, r^3..r^4, r^5..r^8,
 *     r^9..r^16).
 *   - The 16-element loop processes elements in pairs with two independent
 *     accumulator triples (slo0/shi0/smid0 and slo1/shi1/smid1) and
 *     micro-fused memory-operand vpclmulqdq from the L1 stack table.
 *     Element 15 absorbs the running accumulator `acc` last, hiding the
 *     previous reduction latency behind 45 independent vpclmulqdq ops.
 *   - Batch mul and mul_add unroll 2x, interleaving independent vpclmulqdq
 *     instructions to hide the 5-7 cycle multiply latency.
 */

#if defined(TPC_USE_ASM) && defined(__x86_64__) && \
    defined(__AVX__) && defined(__PCLMUL__)

.section .rodata
.balign 16
.Lgf128_poly_pclmul:
    .quad 0x87
    .quad 0x00

.text

/* Single XMM GF(2^128) multiply: dst = a * b. Clobbers t0..t3. */
.macro GF128_MUL_XMM_VEX dst, a, b, poly, t0, t1, t2, t3
    vpsrldq     $8, \a, \t0
    vpsrldq     $8, \b, \t1
    vpclmulqdq  $0x00, \b, \a, \t2
    vpclmulqdq  $0x11, \b, \a, \t3
    vpxor       \a, \t0, \t0
    vpxor       \b, \t1, \t1
    vpclmulqdq  $0x00, \t1, \t0, \t0
    vpxor       \t2, \t0, \t0
    vpxor       \t3, \t0, \t0
    vpslldq     $8, \t0, \t1
    vpsrldq     $8, \t0, \t0
    vpxor       \t1, \t2, \t2
    vpxor       \t0, \t3, \t3
    vpclmulqdq  $0x01, \poly, \t3, \t0
    vpslldq     $8, \t0, \t1
    vpsrldq     $8, \t0, \t0
    vpxor       \t1, \t2, \t2
    vpxor       \t0, \t3, \t3
    vpclmulqdq  $0x00, \poly, \t3, \t0
    vpxor       \t0, \t2, \dst
.endm

/*
 * Interleaved 2-way XMM multiply by a common scalar (b, bx):
 *   dst0 = a0 * b, dst1 = a1 * b.
 * Clobbers lo0, hi0, m0, lo1, hi1, m1, t0, t1.
 */
.macro GF128_MUL2_SCALAR_XMM dst0, dst1, a0, a1, b, bx, poly, \
                             lo0, hi0, m0, lo1, hi1, m1, t0, t1
    vpsrldq     $8, \a0, \m0
    vpsrldq     $8, \a1, \m1
    vpclmulqdq  $0x00, \b, \a0, \lo0
    vpclmulqdq  $0x00, \b, \a1, \lo1
    vpclmulqdq  $0x11, \b, \a0, \hi0
    vpclmulqdq  $0x11, \b, \a1, \hi1
    vpxor       \a0, \m0, \m0
    vpxor       \a1, \m1, \m1
    vpclmulqdq  $0x00, \bx, \m0, \m0
    vpclmulqdq  $0x00, \bx, \m1, \m1
    vpxor       \lo0, \m0, \m0
    vpxor       \lo1, \m1, \m1
    vpxor       \hi0, \m0, \m0
    vpxor       \hi1, \m1, \m1
    vpslldq     $8, \m0, \t0
    vpslldq     $8, \m1, \t1
    vpsrldq     $8, \m0, \m0
    vpsrldq     $8, \m1, \m1
    vpxor       \t0, \lo0, \lo0
    vpxor       \t1, \lo1, \lo1
    vpxor       \m0, \hi0, \hi0
    vpxor       \m1, \hi1, \hi1
    vpclmulqdq  $0x01, \poly, \hi0, \m0
    vpclmulqdq  $0x01, \poly, \hi1, \m1
    vpslldq     $8, \m0, \t0
    vpslldq     $8, \m1, \t1
    vpsrldq     $8, \m0, \m0
    vpsrldq     $8, \m1, \m1
    vpxor       \t0, \lo0, \lo0
    vpxor       \t1, \lo1, \lo1
    vpxor       \m0, \hi0, \hi0
    vpxor       \m1, \hi1, \hi1
    vpclmulqdq  $0x00, \poly, \hi0, \m0
    vpclmulqdq  $0x00, \poly, \hi1, \m1
    vpxor       \m0, \lo0, \dst0
    vpxor       \m1, \lo1, \dst1
.endm

/*
 * Accumulate two elements (k, k+1) from r8 + 16*k into dual accumulators
 * (xmm0/1/2) and (xmm3/4/5) using rv[k], rx[k] on the stack.
 */
.macro HORNER_PAIR_ACC off_v, off_rv, off_rx
    vmovdqu     \off_v(%r8), %xmm6
    vmovdqu     (\off_v + 16)(%r8), %xmm7
    vpsrldq     $8, %xmm6, %xmm8
    vpsrldq     $8, %xmm7, %xmm9
    vpclmulqdq  $0x00, \off_rv(%rsp), %xmm6, %xmm10
    vpclmulqdq  $0x00, (\off_rv + 16)(%rsp), %xmm7, %xmm11
    vpclmulqdq  $0x11, \off_rv(%rsp), %xmm6, %xmm12
    vpclmulqdq  $0x11, (\off_rv + 16)(%rsp), %xmm7, %xmm13
    vpxor       %xmm6, %xmm8, %xmm8
    vpxor       %xmm7, %xmm9, %xmm9
    vpxor       %xmm10, %xmm0, %xmm0
    vpxor       %xmm11, %xmm3, %xmm3
    vpclmulqdq  $0x00, \off_rx(%rsp), %xmm8, %xmm8
    vpclmulqdq  $0x00, (\off_rx + 16)(%rsp), %xmm9, %xmm9
    vpxor       %xmm12, %xmm1, %xmm1
    vpxor       %xmm13, %xmm4, %xmm4
    vpxor       %xmm8,  %xmm2, %xmm2
    vpxor       %xmm9,  %xmm5, %xmm5
.endm

/* =========================================================================
 * void tpc_f128_horner_pclmul_asm(tpc_gf_t *out, const tpc_gf_t *v,
 *                                 size_t cnt, const tpc_gf_t *r)
 *   rdi = out, rsi = v, rdx = cnt, rcx = r
 * =========================================================================
 */
.balign 32
.globl tpc_f128_horner_pclmul_asm
.type tpc_f128_horner_pclmul_asm, @function
tpc_f128_horner_pclmul_asm:
    .cfi_startproc
    vpxor       %xmm14, %xmm14, %xmm14      /* acc = 0 */
    testq       %rdx, %rdx
    jz          .Lpcl_horner_store_noframe

    vmovdqa     .Lgf128_poly_pclmul(%rip), %xmm15
    vmovdqu     (%rcx), %xmm0               /* xmm0 = r^1 */
    cmpq        $8, %rdx
    jb          .Lpcl_horner_short

    /* Allocate 16-byte aligned 512-byte table: rv[0..15] at 0..240, rx[0..15] at 256..496. */
    subq        $520, %rsp
    .cfi_def_cfa_offset 528

    /* Store rv[0] = r^1, rx[0] */
    vmovdqa     %xmm0, 0(%rsp)
    vpsrldq     $8, %xmm0, %xmm1
    vpxor       %xmm0, %xmm1, %xmm1
    vmovdqa     %xmm1, 256(%rsp)

    /* r^2 = r^1 * r^1 */
    GF128_MUL_XMM_VEX %xmm1, %xmm0, %xmm0, %xmm15, %xmm2, %xmm3, %xmm4, %xmm5
    vmovdqa     %xmm1, 16(%rsp)
    vpsrldq     $8, %xmm1, %xmm2
    vpxor       %xmm1, %xmm2, %xmm2
    vmovdqa     %xmm2, 272(%rsp)

    /* (r^3, r^4) = (r^1, r^2) * r^2 */
    GF128_MUL2_SCALAR_XMM %xmm12, %xmm13, %xmm0, %xmm1, %xmm1, %xmm2, %xmm15, \
                          %xmm3, %xmm4, %xmm5, %xmm6, %xmm7, %xmm8, %xmm9, %xmm10
    vmovdqa     %xmm12, 32(%rsp)
    vmovdqa     %xmm13, 48(%rsp)
    vpsrldq     $8, %xmm12, %xmm3
    vpsrldq     $8, %xmm13, %xmm4
    vpxor       %xmm12, %xmm3, %xmm3
    vpxor       %xmm13, %xmm4, %xmm4
    vmovdqa     %xmm3, 288(%rsp)
    vmovdqa     %xmm4, 304(%rsp)

    /* (r^5..r^8) = (r^1..r^4) * r^4 (xmm13 = r^4, xmm4 = rx(r^4)) */
    vmovdqa     %xmm13, %xmm11              /* b = r^4 */
    vmovdqa     %xmm4,  %xmm12              /* bx = rx(r^4) */
    vmovdqa     0(%rsp),  %xmm0
    vmovdqa     16(%rsp), %xmm1
    GF128_MUL2_SCALAR_XMM %xmm13, %xmm14, %xmm0, %xmm1, %xmm11, %xmm12, %xmm15, \
                          %xmm2, %xmm3, %xmm4, %xmm5, %xmm6, %xmm7, %xmm8, %xmm9
    vmovdqa     %xmm13, 64(%rsp)
    vmovdqa     %xmm14, 80(%rsp)
    vpsrldq     $8, %xmm13, %xmm2
    vpsrldq     $8, %xmm14, %xmm3
    vpxor       %xmm13, %xmm2, %xmm2
    vpxor       %xmm14, %xmm3, %xmm3
    vmovdqa     %xmm2, 320(%rsp)
    vmovdqa     %xmm3, 336(%rsp)

    vmovdqa     32(%rsp), %xmm0
    vmovdqa     48(%rsp), %xmm1
    GF128_MUL2_SCALAR_XMM %xmm13, %xmm14, %xmm0, %xmm1, %xmm11, %xmm12, %xmm15, \
                          %xmm2, %xmm3, %xmm4, %xmm5, %xmm6, %xmm7, %xmm8, %xmm9
    vmovdqa     %xmm13, 96(%rsp)
    vmovdqa     %xmm14, 112(%rsp)
    vpsrldq     $8, %xmm13, %xmm2
    vpsrldq     $8, %xmm14, %xmm3
    vpxor       %xmm13, %xmm2, %xmm2
    vpxor       %xmm14, %xmm3, %xmm3
    vmovdqa     %xmm2, 352(%rsp)
    vmovdqa     %xmm3, 368(%rsp)

    cmpq        $16, %rdx
    jb          .Lpcl_horner_block8_init

    /* (r^9..r^16) = (r^1..r^8) * r^8 (xmm14 = r^8, xmm3 = rx(r^8)) */
    vmovdqa     %xmm14, %xmm11
    vmovdqa     %xmm3,  %xmm12
    xorl        %eax, %eax
.Lpcl_pow_loop:
    vmovdqa     0(%rsp,%rax),  %xmm0
    vmovdqa     16(%rsp,%rax), %xmm1
    GF128_MUL2_SCALAR_XMM %xmm13, %xmm14, %xmm0, %xmm1, %xmm11, %xmm12, %xmm15, \
                          %xmm2, %xmm3, %xmm4, %xmm5, %xmm6, %xmm7, %xmm8, %xmm9
    vmovdqa     %xmm13, 128(%rsp,%rax)
    vmovdqa     %xmm14, 144(%rsp,%rax)
    vpsrldq     $8, %xmm13, %xmm2
    vpsrldq     $8, %xmm14, %xmm3
    vpxor       %xmm13, %xmm2, %xmm2
    vpxor       %xmm14, %xmm3, %xmm3
    vmovdqa     %xmm2, 384(%rsp,%rax)
    vmovdqa     %xmm3, 400(%rsp,%rax)
    addq        $32, %rax
    cmpq        $128, %rax
    jb          .Lpcl_pow_loop

    vpxor       %xmm14, %xmm14, %xmm14      /* acc = 0 */
    movq        %rdx, %rax
    shlq        $4, %rax
    leaq        (%rsi,%rax), %r8

.balign 32
.Lpcl_horner_loop16:
    subq        $256, %r8
    subq        $16, %rdx

    /* Pair (0, 1): initialize dual accumulators directly. */
    vmovdqu     0(%r8),  %xmm6
    vmovdqu     16(%r8), %xmm7
    vpsrldq     $8, %xmm6, %xmm8
    vpsrldq     $8, %xmm7, %xmm9
    vpclmulqdq  $0x00, 0(%rsp),  %xmm6, %xmm0
    vpclmulqdq  $0x00, 16(%rsp), %xmm7, %xmm3
    vpclmulqdq  $0x11, 0(%rsp),  %xmm6, %xmm1
    vpclmulqdq  $0x11, 16(%rsp), %xmm7, %xmm4
    vpxor       %xmm6, %xmm8, %xmm8
    vpxor       %xmm7, %xmm9, %xmm9
    vpclmulqdq  $0x00, 256(%rsp), %xmm8, %xmm2
    vpclmulqdq  $0x00, 272(%rsp), %xmm9, %xmm5

    HORNER_PAIR_ACC 32,  32,  288
    HORNER_PAIR_ACC 64,  64,  320
    HORNER_PAIR_ACC 96,  96,  352
    HORNER_PAIR_ACC 128, 128, 384
    HORNER_PAIR_ACC 160, 160, 416
    HORNER_PAIR_ACC 192, 192, 448

    /* Final pair (14, 15): absorb acc into element 15. */
    vmovdqu     224(%r8), %xmm6
    vmovdqu     240(%r8), %xmm7
    vpxor       %xmm14, %xmm7, %xmm7
    vpsrldq     $8, %xmm6, %xmm8
    vpsrldq     $8, %xmm7, %xmm9
    vpclmulqdq  $0x00, 224(%rsp), %xmm6, %xmm10
    vpclmulqdq  $0x00, 240(%rsp), %xmm7, %xmm11
    vpclmulqdq  $0x11, 224(%rsp), %xmm6, %xmm12
    vpclmulqdq  $0x11, 240(%rsp), %xmm7, %xmm13
    vpxor       %xmm6, %xmm8, %xmm8
    vpxor       %xmm7, %xmm9, %xmm9
    vpxor       %xmm10, %xmm0, %xmm0
    vpxor       %xmm11, %xmm3, %xmm3
    vpclmulqdq  $0x00, 480(%rsp), %xmm8, %xmm8
    vpclmulqdq  $0x00, 496(%rsp), %xmm9, %xmm9
    vpxor       %xmm12, %xmm1, %xmm1
    vpxor       %xmm13, %xmm4, %xmm4
    vpxor       %xmm8,  %xmm2, %xmm2
    vpxor       %xmm9,  %xmm5, %xmm5

    /* Merge dual accumulators and reduce 256 -> 128. */
    vpxor       %xmm3, %xmm0, %xmm0         /* slo */
    vpxor       %xmm4, %xmm1, %xmm1         /* shi */
    vpxor       %xmm5, %xmm2, %xmm2         /* smid_raw */
    vpxor       %xmm0, %xmm2, %xmm2
    vpxor       %xmm1, %xmm2, %xmm2         /* smid */
    vpslldq     $8, %xmm2, %xmm3
    vpsrldq     $8, %xmm2, %xmm2
    vpxor       %xmm3, %xmm0, %xmm0         /* sL */
    vpxor       %xmm2, %xmm1, %xmm1         /* sH */
    vpclmulqdq  $0x01, %xmm15, %xmm1, %xmm2
    vpslldq     $8, %xmm2, %xmm3
    vpsrldq     $8, %xmm2, %xmm2
    vpxor       %xmm3, %xmm0, %xmm0
    vpxor       %xmm2, %xmm1, %xmm1
    vpclmulqdq  $0x00, %xmm15, %xmm1, %xmm2
    vpxor       %xmm2, %xmm0, %xmm14        /* new acc */

    cmpq        $16, %rdx
    jae         .Lpcl_horner_loop16

    cmpq        $8, %rdx
    jb          .Lpcl_horner_tail1_frame
    jmp         .Lpcl_horner_block8

.Lpcl_horner_block8_init:
    vpxor       %xmm14, %xmm14, %xmm14      /* acc = 0 */

.Lpcl_horner_block8:
    subq        $8, %rdx
    movq        %rdx, %rax
    shlq        $4, %rax
    leaq        (%rsi,%rax), %r8

    vmovdqu     0(%r8),  %xmm6
    vmovdqu     16(%r8), %xmm7
    vpsrldq     $8, %xmm6, %xmm8
    vpsrldq     $8, %xmm7, %xmm9
    vpclmulqdq  $0x00, 0(%rsp),  %xmm6, %xmm0
    vpclmulqdq  $0x00, 16(%rsp), %xmm7, %xmm3
    vpclmulqdq  $0x11, 0(%rsp),  %xmm6, %xmm1
    vpclmulqdq  $0x11, 16(%rsp), %xmm7, %xmm4
    vpxor       %xmm6, %xmm8, %xmm8
    vpxor       %xmm7, %xmm9, %xmm9
    vpclmulqdq  $0x00, 256(%rsp), %xmm8, %xmm2
    vpclmulqdq  $0x00, 272(%rsp), %xmm9, %xmm5

    HORNER_PAIR_ACC 32, 32, 288
    HORNER_PAIR_ACC 64, 64, 320

    vmovdqu     96(%r8),  %xmm6
    vmovdqu     112(%r8), %xmm7
    vpxor       %xmm14, %xmm7, %xmm7
    vpsrldq     $8, %xmm6, %xmm8
    vpsrldq     $8, %xmm7, %xmm9
    vpclmulqdq  $0x00, 96(%rsp),  %xmm6, %xmm10
    vpclmulqdq  $0x00, 112(%rsp), %xmm7, %xmm11
    vpclmulqdq  $0x11, 96(%rsp),  %xmm6, %xmm12
    vpclmulqdq  $0x11, 112(%rsp), %xmm7, %xmm13
    vpxor       %xmm6, %xmm8, %xmm8
    vpxor       %xmm7, %xmm9, %xmm9
    vpxor       %xmm10, %xmm0, %xmm0
    vpxor       %xmm11, %xmm3, %xmm3
    vpclmulqdq  $0x00, 352(%rsp), %xmm8, %xmm8
    vpclmulqdq  $0x00, 368(%rsp), %xmm9, %xmm9
    vpxor       %xmm12, %xmm1, %xmm1
    vpxor       %xmm13, %xmm4, %xmm4
    vpxor       %xmm8,  %xmm2, %xmm2
    vpxor       %xmm9,  %xmm5, %xmm5

    vpxor       %xmm3, %xmm0, %xmm0
    vpxor       %xmm4, %xmm1, %xmm1
    vpxor       %xmm5, %xmm2, %xmm2
    vpxor       %xmm0, %xmm2, %xmm2
    vpxor       %xmm1, %xmm2, %xmm2
    vpslldq     $8, %xmm2, %xmm3
    vpsrldq     $8, %xmm2, %xmm2
    vpxor       %xmm3, %xmm0, %xmm0
    vpxor       %xmm2, %xmm1, %xmm1
    vpclmulqdq  $0x01, %xmm15, %xmm1, %xmm2
    vpslldq     $8, %xmm2, %xmm3
    vpsrldq     $8, %xmm2, %xmm2
    vpxor       %xmm3, %xmm0, %xmm0
    vpxor       %xmm2, %xmm1, %xmm1
    vpclmulqdq  $0x00, %xmm15, %xmm1, %xmm2
    vpxor       %xmm2, %xmm0, %xmm14

.Lpcl_horner_tail1_frame:
    vmovdqa     0(%rsp), %xmm0              /* reload r^1 */
    addq        $520, %rsp
    .cfi_def_cfa_offset 8

.Lpcl_horner_short:
    testq       %rdx, %rdx
    jz          .Lpcl_horner_store_noframe
.Lpcl_horner_tail1_loop:
    decq        %rdx
    movq        %rdx, %rax
    shlq        $4, %rax
    vmovdqu     (%rsi,%rax), %xmm1
    vpxor       %xmm14, %xmm1, %xmm1
    GF128_MUL_XMM_VEX %xmm14, %xmm1, %xmm0, %xmm15, %xmm2, %xmm3, %xmm4, %xmm5
    testq       %rdx, %rdx
    jnz         .Lpcl_horner_tail1_loop

.Lpcl_horner_store_noframe:
    vmovdqu     %xmm14, (%rdi)
    ret
    .cfi_endproc
.size tpc_f128_horner_pclmul_asm, .-tpc_f128_horner_pclmul_asm

/* =========================================================================
 * void tpc_f128_mul_batch_pclmul_asm(tpc_gf_t *out, const tpc_gf_t *a,
 *                                    const tpc_gf_t *b, size_t n)
 *   rdi = out, rsi = a, rdx = b, rcx = n
 * =========================================================================
 */
.balign 32
.globl tpc_f128_mul_batch_pclmul_asm
.type tpc_f128_mul_batch_pclmul_asm, @function
tpc_f128_mul_batch_pclmul_asm:
    .cfi_startproc
    testq       %rcx, %rcx
    jz          .Lpcl_mulb_done
    vmovdqa     .Lgf128_poly_pclmul(%rip), %xmm15

    cmpq        $2, %rcx
    jb          .Lpcl_mulb_tail1

.balign 32
.Lpcl_mulb_loop2:
    vmovdqu     0(%rsi),  %xmm0
    vmovdqu     0(%rdx),  %xmm1
    vmovdqu     16(%rsi), %xmm8
    vmovdqu     16(%rdx), %xmm9

    vpsrldq     $8, %xmm0, %xmm2
    vpsrldq     $8, %xmm1, %xmm3
    vpsrldq     $8, %xmm8, %xmm10
    vpsrldq     $8, %xmm9, %xmm11

    vpclmulqdq  $0x00, %xmm1, %xmm0, %xmm4
    vpclmulqdq  $0x00, %xmm9, %xmm8, %xmm12
    vpclmulqdq  $0x11, %xmm1, %xmm0, %xmm5
    vpclmulqdq  $0x11, %xmm9, %xmm8, %xmm13

    vpxor       %xmm0, %xmm2, %xmm2
    vpxor       %xmm1, %xmm3, %xmm3
    vpxor       %xmm8, %xmm10, %xmm10
    vpxor       %xmm9, %xmm11, %xmm11

    vpclmulqdq  $0x00, %xmm3, %xmm2, %xmm2
    vpclmulqdq  $0x00, %xmm11, %xmm10, %xmm10

    vpxor       %xmm4, %xmm2, %xmm2
    vpxor       %xmm12, %xmm10, %xmm10
    vpxor       %xmm5, %xmm2, %xmm2
    vpxor       %xmm13, %xmm10, %xmm10

    vpslldq     $8, %xmm2, %xmm6
    vpslldq     $8, %xmm10, %xmm14
    vpsrldq     $8, %xmm2, %xmm2
    vpsrldq     $8, %xmm10, %xmm10
    vpxor       %xmm6, %xmm4, %xmm4
    vpxor       %xmm14, %xmm12, %xmm12
    vpxor       %xmm2, %xmm5, %xmm5
    vpxor       %xmm10, %xmm13, %xmm13

    vpclmulqdq  $0x01, %xmm15, %xmm5, %xmm2
    vpclmulqdq  $0x01, %xmm15, %xmm13, %xmm10

    vpslldq     $8, %xmm2, %xmm6
    vpslldq     $8, %xmm10, %xmm14
    vpsrldq     $8, %xmm2, %xmm2
    vpsrldq     $8, %xmm10, %xmm10
    vpxor       %xmm6, %xmm4, %xmm4
    vpxor       %xmm14, %xmm12, %xmm12
    vpxor       %xmm2, %xmm5, %xmm5
    vpxor       %xmm10, %xmm13, %xmm13

    vpclmulqdq  $0x00, %xmm15, %xmm5, %xmm2
    vpclmulqdq  $0x00, %xmm15, %xmm13, %xmm10
    vpxor       %xmm2, %xmm4, %xmm4
    vpxor       %xmm10, %xmm12, %xmm12

    vmovdqu     %xmm4,  0(%rdi)
    vmovdqu     %xmm12, 16(%rdi)

    addq        $32, %rsi
    addq        $32, %rdx
    addq        $32, %rdi
    subq        $2, %rcx
    cmpq        $2, %rcx
    jae         .Lpcl_mulb_loop2

.Lpcl_mulb_tail1:
    testq       %rcx, %rcx
    jz          .Lpcl_mulb_done
    vmovdqu     (%rsi), %xmm0
    vmovdqu     (%rdx), %xmm1
    GF128_MUL_XMM_VEX %xmm4, %xmm0, %xmm1, %xmm15, %xmm2, %xmm3, %xmm5, %xmm6
    vmovdqu     %xmm4, (%rdi)

.Lpcl_mulb_done:
    ret
    .cfi_endproc
.size tpc_f128_mul_batch_pclmul_asm, .-tpc_f128_mul_batch_pclmul_asm

/* =========================================================================
 * void tpc_f128_mul_add_batch_pclmul_asm(tpc_gf_t *out, const tpc_gf_t *a,
 *                                        const tpc_gf_t *b, const tpc_gf_t *c,
 *                                        const tpc_gf_t *d, size_t n)
 *   rdi = out, rsi = a, rdx = b, rcx = c, r8 = d, r9 = n
 * =========================================================================
 */
.balign 32
.globl tpc_f128_mul_add_batch_pclmul_asm
.type tpc_f128_mul_add_batch_pclmul_asm, @function
tpc_f128_mul_add_batch_pclmul_asm:
    .cfi_startproc
    testq       %r9, %r9
    jz          .Lpcl_madb_done
    vmovdqa     .Lgf128_poly_pclmul(%rip), %xmm15

.balign 32
.Lpcl_madb_loop:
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

    vpxor       %xmm5, %xmm4, %xmm4
    vpxor       %xmm7, %xmm6, %xmm6

    vpclmulqdq  $0x00, %xmm9,  %xmm8,  %xmm8
    vpclmulqdq  $0x00, %xmm11, %xmm10, %xmm10

    vpxor       %xmm10, %xmm8, %xmm8
    vpxor       %xmm4,  %xmm8, %xmm8
    vpxor       %xmm6,  %xmm8, %xmm8

    vpslldq     $8, %xmm8, %xmm9
    vpsrldq     $8, %xmm8, %xmm8
    vpxor       %xmm9, %xmm4, %xmm4
    vpxor       %xmm8, %xmm6, %xmm6

    vpclmulqdq  $0x01, %xmm15, %xmm6, %xmm8
    vpslldq     $8, %xmm8, %xmm9
    vpsrldq     $8, %xmm8, %xmm8
    vpxor       %xmm9, %xmm4, %xmm4
    vpxor       %xmm8, %xmm6, %xmm6
    vpclmulqdq  $0x00, %xmm15, %xmm6, %xmm8
    vpxor       %xmm8, %xmm4, %xmm4

    vmovdqu     %xmm4, (%rdi)
    addq        $16, %rsi
    addq        $16, %rdx
    addq        $16, %rcx
    addq        $16, %r8
    addq        $16, %rdi
    decq        %r9
    jnz         .Lpcl_madb_loop

.Lpcl_madb_done:
    ret
    .cfi_endproc
.size tpc_f128_mul_add_batch_pclmul_asm, .-tpc_f128_mul_add_batch_pclmul_asm

#endif /* TPC_USE_ASM && __x86_64__ && AVX + PCLMUL && !VPCLMUL */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
