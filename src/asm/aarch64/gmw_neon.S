/*
 * Hand-written AArch64 NEON assembly kernels for GMW AND-gate evaluation
 * and bulk XOR (bytes and GF(2^128) arrays):
 *   - tpc_gmw_eval_and_p0_neon_asm
 *   - tpc_gmw_eval_and_p1_neon_asm
 *   - tpc_gmw_xor_bytes_neon_asm
 *   - tpc_gmw_xor_bytes_const_neon_asm
 *   - tpc_gmw_xor_gf128_neon_asm
 *   - tpc_gmw_xor_gf128_const_neon_asm
 *
 * Schedule summary:
 *   - eval_and_p0/p1 process 8 gates per iteration in 4 pairs of 2 gates
 *     using paired `ldp q, q` / `stp q, q` loads and stores (halving load/
 *     store instruction count vs the compiler's single `ldur`/`stur` loop)
 *     and caller-saved v0..v7, v16..v31 (zero vector callee-save spills).
 *   - Bulk XOR kernels process 64 bytes (4 GF128 elements) per iteration
 *     with paired `ldp q, q` / `stp q, q`, reducing the hot loop from
 *     21-27 instructions per 64 bytes down to 12-16 instructions.
 */

#if defined(TPC_USE_ASM) && defined(__aarch64__) && defined(__ARM_NEON)

.text

/* Process 2 gates (k, k+1) for P0 using dm8 in v0, em8 in v1. */
.macro GMW_AND_P0_PAIR_A64 k0, k1
    dup     v16.16b, v0.b[\k0]              /* dm0 */
    dup     v17.16b, v0.b[\k1]              /* dm1 */
    dup     v18.16b, v1.b[\k0]              /* em0 */
    dup     v19.16b, v1.b[\k1]              /* em1 */

    ldp     q20, q21, [x12], #32            /* tb_mac */
    ldp     q22, q23, [x10], #32            /* ta_mac */
    ldp     q24, q25, [x14], #32            /* tc_mac */
    and     v20.16b, v20.16b, v16.16b
    and     v21.16b, v21.16b, v17.16b
    and     v22.16b, v22.16b, v18.16b
    and     v23.16b, v23.16b, v19.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v25.16b, v25.16b, v21.16b
    eor     v24.16b, v24.16b, v22.16b
    eor     v25.16b, v25.16b, v23.16b
    stp     q24, q25, [x8], #32             /* out_mac */

    ldp     q20, q21, [x13], #32            /* tb_key */
    ldp     q22, q23, [x11], #32            /* ta_key */
    ldp     q24, q25, [x15], #32            /* tc_key */
    and     v20.16b, v20.16b, v16.16b
    and     v21.16b, v21.16b, v17.16b
    and     v22.16b, v22.16b, v18.16b
    and     v23.16b, v23.16b, v19.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v25.16b, v25.16b, v21.16b
    eor     v24.16b, v24.16b, v22.16b
    eor     v25.16b, v25.16b, v23.16b
    stp     q24, q25, [x9], #32             /* out_key */
.endm

/* Process 2 gates (k, k+1) for P1 using dm8=v0, em8=v1, dem8=v2, delta=v31. */
.macro GMW_AND_P1_PAIR_A64 k0, k1
    dup     v16.16b, v0.b[\k0]              /* dm0 */
    dup     v17.16b, v0.b[\k1]              /* dm1 */
    dup     v18.16b, v1.b[\k0]              /* em0 */
    dup     v19.16b, v1.b[\k1]              /* em1 */

    ldp     q20, q21, [x12], #32            /* tb_mac */
    ldp     q22, q23, [x10], #32            /* ta_mac */
    ldp     q24, q25, [x14], #32            /* tc_mac */
    and     v20.16b, v20.16b, v16.16b
    and     v21.16b, v21.16b, v17.16b
    and     v22.16b, v22.16b, v18.16b
    and     v23.16b, v23.16b, v19.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v25.16b, v25.16b, v21.16b
    eor     v24.16b, v24.16b, v22.16b
    eor     v25.16b, v25.16b, v23.16b
    stp     q24, q25, [x8], #32             /* out_mac */

    dup     v26.16b, v2.b[\k0]              /* dem0 */
    dup     v27.16b, v2.b[\k1]              /* dem1 */
    ldp     q20, q21, [x13], #32            /* tb_key */
    ldp     q22, q23, [x11], #32            /* ta_key */
    ldp     q24, q25, [x15], #32            /* tc_key */
    and     v26.16b, v26.16b, v31.16b       /* dem0 & delta */
    and     v27.16b, v27.16b, v31.16b       /* dem1 & delta */
    and     v20.16b, v20.16b, v16.16b
    and     v21.16b, v21.16b, v17.16b
    and     v22.16b, v22.16b, v18.16b
    and     v23.16b, v23.16b, v19.16b
    eor     v24.16b, v24.16b, v26.16b
    eor     v25.16b, v25.16b, v27.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v25.16b, v25.16b, v21.16b
    eor     v24.16b, v24.16b, v22.16b
    eor     v25.16b, v25.16b, v23.16b
    stp     q24, q25, [x9], #32             /* out_key */
.endm

/* =========================================================================
 * void tpc_gmw_eval_and_p0_neon_asm(const tpc_gmw_and_args_t *args)
 * =========================================================================
 */
.balign 16
.globl tpc_gmw_eval_and_p0_neon_asm
.type tpc_gmw_eval_and_p0_neon_asm, %function
tpc_gmw_eval_and_p0_neon_asm:
    .cfi_startproc
    ldr     x1,  [x0, #0]                   /* out_bit */
    ldr     x8,  [x0, #8]                   /* out_mac */
    ldr     x9,  [x0, #16]                  /* out_key */
    ldr     x2,  [x0, #24]                  /* d_open */
    ldr     x3,  [x0, #32]                  /* e_open */
    ldr     x4,  [x0, #40]                  /* ta_bit */
    ldr     x10, [x0, #48]                  /* ta_mac */
    ldr     x11, [x0, #56]                  /* ta_key */
    ldr     x5,  [x0, #64]                  /* tb_bit */
    ldr     x12, [x0, #72]                  /* tb_mac */
    ldr     x13, [x0, #80]                  /* tb_key */
    ldr     x6,  [x0, #88]                  /* tc_bit */
    ldr     x14, [x0, #96]                  /* tc_mac */
    ldr     x15, [x0, #104]                 /* tc_key */
    ldr     x7,  [x0, #112]                 /* n */

    cmp     x7, #8
    b.lo    .Lp0n_tail

.balign 16
.Lp0n_loop8:
    ldr     d0, [x2], #8                    /* d_open */
    ldr     d1, [x3], #8                    /* e_open */
    ldr     d2, [x4], #8                    /* ta_bit */
    ldr     d3, [x5], #8                    /* tb_bit */
    ldr     d4, [x6], #8                    /* tc_bit */
    eor     v3.8b, v3.8b, v1.8b             /* tb ^ e */
    and     v3.8b, v3.8b, v0.8b             /* d & (tb ^ e) */
    and     v2.8b, v2.8b, v1.8b             /* e & ta */
    eor     v4.8b, v4.8b, v3.8b
    eor     v4.8b, v4.8b, v2.8b
    str     d4, [x1], #8                    /* out_bit */
    neg     v0.8b, v0.8b                    /* dm8 */
    neg     v1.8b, v1.8b                    /* em8 */

    GMW_AND_P0_PAIR_A64 0, 1
    GMW_AND_P0_PAIR_A64 2, 3
    GMW_AND_P0_PAIR_A64 4, 5
    GMW_AND_P0_PAIR_A64 6, 7

    sub     x7, x7, #8
    cmp     x7, #8
    b.hs    .Lp0n_loop8

.Lp0n_tail:
    cbz     x7, .Lp0n_done
.Lp0n_tail_loop:
    ldrb    w16, [x2], #1                   /* d */
    ldrb    w17, [x3], #1                   /* e */
    ldrb    w0,  [x5], #1                   /* tb_bit */
    eor     w0,  w0, w17                    /* tb ^ e */
    and     w0,  w0, w16                    /* d & (tb ^ e) */
    ldrb    w18, [x4], #1                   /* ta_bit */
    and     w18, w18, w17
    eor     w0,  w0, w18
    ldrb    w18, [x6], #1                   /* tc_bit */
    eor     w0,  w0, w18
    strb    w0,  [x1], #1

    neg     x16, x16
    neg     x17, x17
    dup     v16.2d, x16
    dup     v17.2d, x17

    ldr     q20, [x12], #16
    ldr     q22, [x10], #16
    ldr     q24, [x14], #16
    and     v20.16b, v20.16b, v16.16b
    and     v22.16b, v22.16b, v17.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v24.16b, v24.16b, v22.16b
    str     q24, [x8], #16

    ldr     q20, [x13], #16
    ldr     q22, [x11], #16
    ldr     q24, [x15], #16
    and     v20.16b, v20.16b, v16.16b
    and     v22.16b, v22.16b, v17.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v24.16b, v24.16b, v22.16b
    str     q24, [x9], #16

    subs    x7, x7, #1
    b.ne    .Lp0n_tail_loop

.Lp0n_done:
    ret
    .cfi_endproc
.size tpc_gmw_eval_and_p0_neon_asm, .-tpc_gmw_eval_and_p0_neon_asm

/* =========================================================================
 * void tpc_gmw_eval_and_p1_neon_asm(const tpc_gmw_and_args_t *args)
 * =========================================================================
 */
.balign 16
.globl tpc_gmw_eval_and_p1_neon_asm
.type tpc_gmw_eval_and_p1_neon_asm, %function
tpc_gmw_eval_and_p1_neon_asm:
    .cfi_startproc
    ldr     q31, [x0, #120]                 /* delta */
    ldr     x1,  [x0, #0]
    ldr     x8,  [x0, #8]
    ldr     x9,  [x0, #16]
    ldr     x2,  [x0, #24]
    ldr     x3,  [x0, #32]
    ldr     x4,  [x0, #40]
    ldr     x10, [x0, #48]
    ldr     x11, [x0, #56]
    ldr     x5,  [x0, #64]
    ldr     x12, [x0, #72]
    ldr     x13, [x0, #80]
    ldr     x6,  [x0, #88]
    ldr     x14, [x0, #96]
    ldr     x15, [x0, #104]
    ldr     x7,  [x0, #112]

    cmp     x7, #8
    b.lo    .Lp1n_tail

.balign 16
.Lp1n_loop8:
    ldr     d0, [x2], #8
    ldr     d1, [x3], #8
    ldr     d2, [x4], #8
    ldr     d3, [x5], #8
    ldr     d4, [x6], #8
    and     v3.8b, v3.8b, v0.8b
    and     v2.8b, v2.8b, v1.8b
    eor     v4.8b, v4.8b, v3.8b
    eor     v4.8b, v4.8b, v2.8b
    str     d4, [x1], #8
    neg     v0.8b, v0.8b                    /* dm8 */
    neg     v1.8b, v1.8b                    /* em8 */
    and     v2.8b, v0.8b, v1.8b             /* dem8 */

    GMW_AND_P1_PAIR_A64 0, 1
    GMW_AND_P1_PAIR_A64 2, 3
    GMW_AND_P1_PAIR_A64 4, 5
    GMW_AND_P1_PAIR_A64 6, 7

    sub     x7, x7, #8
    cmp     x7, #8
    b.hs    .Lp1n_loop8

.Lp1n_tail:
    cbz     x7, .Lp1n_done
.Lp1n_tail_loop:
    ldrb    w16, [x2], #1
    ldrb    w17, [x3], #1
    ldrb    w0,  [x5], #1
    and     w0,  w0, w16
    ldrb    w18, [x4], #1
    and     w18, w18, w17
    eor     w0,  w0, w18
    ldrb    w18, [x6], #1
    eor     w0,  w0, w18
    strb    w0,  [x1], #1

    neg     x16, x16
    neg     x17, x17
    dup     v16.2d, x16
    dup     v17.2d, x17
    and     v18.16b, v16.16b, v17.16b
    and     v18.16b, v18.16b, v31.16b

    ldr     q20, [x12], #16
    ldr     q22, [x10], #16
    ldr     q24, [x14], #16
    and     v20.16b, v20.16b, v16.16b
    and     v22.16b, v22.16b, v17.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v24.16b, v24.16b, v22.16b
    str     q24, [x8], #16

    ldr     q20, [x13], #16
    ldr     q22, [x11], #16
    ldr     q24, [x15], #16
    and     v20.16b, v20.16b, v16.16b
    and     v22.16b, v22.16b, v17.16b
    eor     v24.16b, v24.16b, v18.16b
    eor     v24.16b, v24.16b, v20.16b
    eor     v24.16b, v24.16b, v22.16b
    str     q24, [x9], #16

    subs    x7, x7, #1
    b.ne    .Lp1n_tail_loop

.Lp1n_done:
    ret
    .cfi_endproc
.size tpc_gmw_eval_and_p1_neon_asm, .-tpc_gmw_eval_and_p1_neon_asm

/* =========================================================================
 * Bulk XOR kernels (AArch64 NEON, paired ldp/stp = 64 bytes/iter)
 * =========================================================================
 */
.balign 16
.globl tpc_gmw_xor_bytes_neon_asm
.type tpc_gmw_xor_bytes_neon_asm, %function
tpc_gmw_xor_bytes_neon_asm:
    .cfi_startproc
    cmp     x3, #64
    b.lo    .Lxbn_loop16_check
.balign 16
.Lxbn_loop64:
    ldp     q0, q1, [x1], #32
    ldp     q2, q3, [x2], #32
    ldp     q4, q5, [x1], #32
    ldp     q6, q7, [x2], #32
    eor     v0.16b, v0.16b, v2.16b
    eor     v1.16b, v1.16b, v3.16b
    eor     v4.16b, v4.16b, v6.16b
    eor     v5.16b, v5.16b, v7.16b
    stp     q0, q1, [x0], #32
    stp     q4, q5, [x0], #32
    sub     x3, x3, #64
    cmp     x3, #64
    b.hs    .Lxbn_loop64

.Lxbn_loop16_check:
    cmp     x3, #16
    b.lo    .Lxbn_tail
.Lxbn_loop16:
    ldr     q0, [x1], #16
    ldr     q1, [x2], #16
    eor     v0.16b, v0.16b, v1.16b
    str     q0, [x0], #16
    sub     x3, x3, #16
    cmp     x3, #16
    b.hs    .Lxbn_loop16

.Lxbn_tail:
    cbz     x3, .Lxbn_done
.Lxbn_tail_loop:
    ldrb    w4, [x1], #1
    ldrb    w5, [x2], #1
    eor     w4, w4, w5
    strb    w4, [x0], #1
    subs    x3, x3, #1
    b.ne    .Lxbn_tail_loop
.Lxbn_done:
    ret
    .cfi_endproc
.size tpc_gmw_xor_bytes_neon_asm, .-tpc_gmw_xor_bytes_neon_asm

.balign 16
.globl tpc_gmw_xor_bytes_const_neon_asm
.type tpc_gmw_xor_bytes_const_neon_asm, %function
tpc_gmw_xor_bytes_const_neon_asm:
    .cfi_startproc
    dup     v16.16b, w3
    cmp     x4, #64
    b.lo    .Lxbcn_loop16_check
.balign 16
.Lxbcn_loop64:
    ldp     q0, q1, [x1], #32
    ldp     q2, q3, [x2], #32
    ldp     q4, q5, [x1], #32
    ldp     q6, q7, [x2], #32
    eor     v0.16b, v0.16b, v2.16b
    eor     v1.16b, v1.16b, v3.16b
    eor     v4.16b, v4.16b, v6.16b
    eor     v5.16b, v5.16b, v7.16b
    eor     v0.16b, v0.16b, v16.16b
    eor     v1.16b, v1.16b, v16.16b
    eor     v4.16b, v4.16b, v16.16b
    eor     v5.16b, v5.16b, v16.16b
    stp     q0, q1, [x0], #32
    stp     q4, q5, [x0], #32
    sub     x4, x4, #64
    cmp     x4, #64
    b.hs    .Lxbcn_loop64

.Lxbcn_loop16_check:
    cmp     x4, #16
    b.lo    .Lxbcn_tail
.Lxbcn_loop16:
    ldr     q0, [x1], #16
    ldr     q1, [x2], #16
    eor     v0.16b, v0.16b, v1.16b
    eor     v0.16b, v0.16b, v16.16b
    str     q0, [x0], #16
    sub     x4, x4, #16
    cmp     x4, #16
    b.hs    .Lxbcn_loop16

.Lxbcn_tail:
    cbz     x4, .Lxbcn_done
.Lxbcn_tail_loop:
    ldrb    w5, [x1], #1
    ldrb    w6, [x2], #1
    eor     w5, w5, w6
    eor     w5, w5, w3
    strb    w5, [x0], #1
    subs    x4, x4, #1
    b.ne    .Lxbcn_tail_loop
.Lxbcn_done:
    ret
    .cfi_endproc
.size tpc_gmw_xor_bytes_const_neon_asm, .-tpc_gmw_xor_bytes_const_neon_asm

.balign 16
.globl tpc_gmw_xor_gf128_neon_asm
.type tpc_gmw_xor_gf128_neon_asm, %function
tpc_gmw_xor_gf128_neon_asm:
    .cfi_startproc
    cmp     x3, #4
    b.lo    .Lxgn_tail1
.balign 16
.Lxgn_loop4:
    ldp     q0, q1, [x1], #32
    ldp     q2, q3, [x2], #32
    ldp     q4, q5, [x1], #32
    ldp     q6, q7, [x2], #32
    eor     v0.16b, v0.16b, v2.16b
    eor     v1.16b, v1.16b, v3.16b
    eor     v4.16b, v4.16b, v6.16b
    eor     v5.16b, v5.16b, v7.16b
    stp     q0, q1, [x0], #32
    stp     q4, q5, [x0], #32
    sub     x3, x3, #4
    cmp     x3, #4
    b.hs    .Lxgn_loop4

.Lxgn_tail1:
    cbz     x3, .Lxgn_done
.Lxgn_tail1_loop:
    ldr     q0, [x1], #16
    ldr     q1, [x2], #16
    eor     v0.16b, v0.16b, v1.16b
    str     q0, [x0], #16
    subs    x3, x3, #1
    b.ne    .Lxgn_tail1_loop
.Lxgn_done:
    ret
    .cfi_endproc
.size tpc_gmw_xor_gf128_neon_asm, .-tpc_gmw_xor_gf128_neon_asm

.balign 16
.globl tpc_gmw_xor_gf128_const_neon_asm
.type tpc_gmw_xor_gf128_const_neon_asm, %function
tpc_gmw_xor_gf128_const_neon_asm:
    .cfi_startproc
    ldr     q16, [x3]
    cmp     x4, #4
    b.lo    .Lxgcn_tail1
.balign 16
.Lxgcn_loop4:
    ldp     q0, q1, [x1], #32
    ldp     q2, q3, [x2], #32
    ldp     q4, q5, [x1], #32
    ldp     q6, q7, [x2], #32
    eor     v0.16b, v0.16b, v2.16b
    eor     v1.16b, v1.16b, v3.16b
    eor     v4.16b, v4.16b, v6.16b
    eor     v5.16b, v5.16b, v7.16b
    eor     v0.16b, v0.16b, v16.16b
    eor     v1.16b, v1.16b, v16.16b
    eor     v4.16b, v4.16b, v16.16b
    eor     v5.16b, v5.16b, v16.16b
    stp     q0, q1, [x0], #32
    stp     q4, q5, [x0], #32
    sub     x4, x4, #4
    cmp     x4, #4
    b.hs    .Lxgcn_loop4

.Lxgcn_tail1:
    cbz     x4, .Lxgcn_done
.Lxgcn_tail1_loop:
    ldr     q0, [x1], #16
    ldr     q1, [x2], #16
    eor     v0.16b, v0.16b, v1.16b
    eor     v0.16b, v0.16b, v16.16b
    str     q0, [x0], #16
    subs    x4, x4, #1
    b.ne    .Lxgcn_tail1_loop
.Lxgcn_done:
    ret
    .cfi_endproc
.size tpc_gmw_xor_gf128_const_neon_asm, .-tpc_gmw_xor_gf128_const_neon_asm

#endif /* TPC_USE_ASM && __aarch64__ && __ARM_NEON */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
