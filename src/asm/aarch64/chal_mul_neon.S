/*
 * Hand-written AArch64 NEON assembly kernel for the sparse challenge
 * negacyclic product accumulation `tpc_chal_mul_acc_u16` (width <= 8,
 * tot = 256 * width):
 *   - tpc_chal_mul_acc_u16_neon_asm
 *
 * Schedule summary (32 NEON v-registers):
 *   - Uses 16 NEON accumulators (v0..v15 = 128 u16s = 256 bytes per outer
 *     pass) and 8 load temporaries (v16..v23) so every inner-loop step
 *     issues 8 paired `ldp q, q` loads interleaved with 16 `add`/`sub .8h`
 *     operations.
 *   - Consumes precomputed byte pointers ptr_add[t] / ptr_sub[t], reducing
 *     the inner loop to 28 instructions per 128 u16s (0.219 insns/mac vs
 *     0.344 insns/mac for the 8-accumulator compiler output).
 */

#if defined(TPC_USE_ASM) && defined(__aarch64__) && defined(__ARM_NEON)

.text

/* =========================================================================
 * void tpc_chal_mul_acc_u16_neon_asm(const tpc_chal_u16_args_t *args)
 *   x0 = args:
 *     0: acc, 8: in, 16: in2, 24: tot (multiple of 256),
 *     32: ptr_add, 40: n_add, 48: ptr_sub, 56: n_sub
 * =========================================================================
 */
.balign 16
.globl tpc_chal_mul_acc_u16_neon_asm
.type tpc_chal_mul_acc_u16_neon_asm, %function
tpc_chal_mul_acc_u16_neon_asm:
    .cfi_startproc
    stp     d8,  d9,  [sp, #-64]!
    .cfi_def_cfa_offset 64
    .cfi_offset d8,  -64
    .cfi_offset d9,  -56
    stp     d10, d11, [sp, #16]
    .cfi_offset d10, -48
    .cfi_offset d11, -40
    stp     d12, d13, [sp, #32]
    .cfi_offset d12, -32
    .cfi_offset d13, -24
    stp     d14, d15, [sp, #48]
    .cfi_offset d14, -16
    .cfi_offset d15, -8

    ldr     x8,  [x0, #0]                   /* x8  = acc */
    ldr     x1,  [x0, #8]                   /* x1  = in */
    ldr     x2,  [x0, #16]                  /* x2  = in2 */
    ldr     x9,  [x0, #24]                  /* x9  = tot (u16s) */
    lsl     x9,  x9,  #1                    /* x9  = tot_bytes (mult of 512) */
    add     x3,  x2,  x9                    /* x3  = in2 + tot */

    /* Build doubled negacyclic buffer in2: 4x q (64 B) per iteration. */
    mov     x4,  x9
.balign 16
.Lchn_neg_loop:
    ldp     q0, q1, [x1], #32
    ldp     q2, q3, [x1], #32
    neg     v4.8h, v0.8h
    neg     v5.8h, v1.8h
    neg     v6.8h, v2.8h
    neg     v7.8h, v3.8h
    stp     q4, q5, [x2], #32
    stp     q6, q7, [x2], #32
    stp     q0, q1, [x3], #32
    stp     q2, q3, [x3], #32
    subs    x4, x4, #64
    b.ne    .Lchn_neg_loop

    ldr     x10, [x0, #32]                  /* x10 = ptr_add */
    ldr     x11, [x0, #40]                  /* x11 = n_add */
    ldr     x12, [x0, #48]                  /* x12 = ptr_sub */
    ldr     x13, [x0, #56]                  /* x13 = n_sub */
    mov     x6,  #0                         /* x6  = byte offset x*2 */

.balign 16
.Lchn_outer16:
    add     x7, x8, x6
    ldp     q0,  q1,  [x7, #0]
    ldp     q2,  q3,  [x7, #32]
    ldp     q4,  q5,  [x7, #64]
    ldp     q6,  q7,  [x7, #96]
    ldp     q8,  q9,  [x7, #128]
    ldp     q10, q11, [x7, #160]
    ldp     q12, q13, [x7, #192]
    ldp     q14, q15, [x7, #224]

    cbz     x11, .Lchn_sub_check
    mov     x1, x10
    mov     x4, x11
.balign 16
.Lchn_add_loop:
    ldr     x3, [x1], #8
    add     x3, x3, x6
    ldp     q16, q17, [x3, #0]
    ldp     q18, q19, [x3, #32]
    ldp     q20, q21, [x3, #64]
    ldp     q22, q23, [x3, #96]
    add     v0.8h,  v0.8h,  v16.8h
    add     v1.8h,  v1.8h,  v17.8h
    add     v2.8h,  v2.8h,  v18.8h
    add     v3.8h,  v3.8h,  v19.8h
    ldp     q16, q17, [x3, #128]
    ldp     q18, q19, [x3, #160]
    add     v4.8h,  v4.8h,  v20.8h
    add     v5.8h,  v5.8h,  v21.8h
    add     v6.8h,  v6.8h,  v22.8h
    add     v7.8h,  v7.8h,  v23.8h
    ldp     q20, q21, [x3, #192]
    ldp     q22, q23, [x3, #224]
    add     v8.8h,  v8.8h,  v16.8h
    add     v9.8h,  v9.8h,  v17.8h
    add     v10.8h, v10.8h, v18.8h
    add     v11.8h, v11.8h, v19.8h
    add     v12.8h, v12.8h, v20.8h
    add     v13.8h, v13.8h, v21.8h
    add     v14.8h, v14.8h, v22.8h
    add     v15.8h, v15.8h, v23.8h
    subs    x4, x4, #1
    b.ne    .Lchn_add_loop

.Lchn_sub_check:
    cbz     x13, .Lchn_store16
    mov     x1, x12
    mov     x4, x13
.balign 16
.Lchn_sub_loop:
    ldr     x3, [x1], #8
    add     x3, x3, x6
    ldp     q16, q17, [x3, #0]
    ldp     q18, q19, [x3, #32]
    ldp     q20, q21, [x3, #64]
    ldp     q22, q23, [x3, #96]
    sub     v0.8h,  v0.8h,  v16.8h
    sub     v1.8h,  v1.8h,  v17.8h
    sub     v2.8h,  v2.8h,  v18.8h
    sub     v3.8h,  v3.8h,  v19.8h
    ldp     q16, q17, [x3, #128]
    ldp     q18, q19, [x3, #160]
    sub     v4.8h,  v4.8h,  v20.8h
    sub     v5.8h,  v5.8h,  v21.8h
    sub     v6.8h,  v6.8h,  v22.8h
    sub     v7.8h,  v7.8h,  v23.8h
    ldp     q20, q21, [x3, #192]
    ldp     q22, q23, [x3, #224]
    sub     v8.8h,  v8.8h,  v16.8h
    sub     v9.8h,  v9.8h,  v17.8h
    sub     v10.8h, v10.8h, v18.8h
    sub     v11.8h, v11.8h, v19.8h
    sub     v12.8h, v12.8h, v20.8h
    sub     v13.8h, v13.8h, v21.8h
    sub     v14.8h, v14.8h, v22.8h
    sub     v15.8h, v15.8h, v23.8h
    subs    x4, x4, #1
    b.ne    .Lchn_sub_loop

.Lchn_store16:
    stp     q0,  q1,  [x7, #0]
    stp     q2,  q3,  [x7, #32]
    stp     q4,  q5,  [x7, #64]
    stp     q6,  q7,  [x7, #96]
    stp     q8,  q9,  [x7, #128]
    stp     q10, q11, [x7, #160]
    stp     q12, q13, [x7, #192]
    stp     q14, q15, [x7, #224]

    add     x6, x6, #256
    cmp     x6, x9
    b.lo    .Lchn_outer16

    ldp     d10, d11, [sp, #16]
    ldp     d12, d13, [sp, #32]
    ldp     d14, d15, [sp, #48]
    ldp     d8,  d9,  [sp], #64
    .cfi_def_cfa_offset 0
    ret
    .cfi_endproc
.size tpc_chal_mul_acc_u16_neon_asm, .-tpc_chal_mul_acc_u16_neon_asm

#endif /* TPC_USE_ASM && __aarch64__ && __ARM_NEON */

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
