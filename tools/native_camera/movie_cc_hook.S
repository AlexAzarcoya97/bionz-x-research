/* Kernel-space movie CC dispatcher trampoline (BM-3.5, E9281).
 *
 * This code lives in a loadable module's .text, so the kernel's module_alloc
 * places it in the executable module region announced at boot
 * (`modules : 0x5f000000 - 0x60000000`). The LIRO dispatcher at
 * MOVIE_CC_DISPATCH_VA is 0x63d8fec6, ~81 MB away from that region, so the
 * patched entry cannot use a Thumb BL (range +-16 MB): it loads this address
 * with MOVW/MOVT and calls it with BLX (see movie_cc_patch below).
 *
 * The trampoline reproduces the 12 stock bytes it replaces:
 *   70b5        push {r4, r5, r6, lr}
 *   0546        mov  r5, r0
 *   0c46        mov  r4, r1
 *   44f5a4fa    bl   0x63ad4418        (PC-relative; replayed as an absolute call)
 *   2846        mov  r0, r5
 * and then resumes at dispatch + 12 (0x63d8fed2, `mov r1, r4`) with the Thumb
 * bit set. The resume is MOVW/MOVT + BX, not `ldr.w pc, [pc, #0]`: Thumb LDR
 * literals are read from Align(PC, 4), and the assembled literal was at +2 from
 * that base, so the alias load produced 0xfed3f000 instead of 0x63d8fed3 and the
 * guest took a prefetch abort at the first dispatch (E9281 run 10). MOVW/MOVT
 * has no alignment hazard and BX interworks on bit[0].
 *
 * The stock BL is PC-relative and this copy runs from module text, so it is
 * replayed as MOVW/MOVT + BLX of the decoded absolute callee, the same
 * constraint and sequence as the user-space container
 * (mods/film_sims/live_picker/film_sim_movie_trampoline.S, E9280).
 *
 * Scratch registers r2/r3 are used before the stock callee runs; the original
 * entry clobbers nothing before the call except r12-free code, and r0/r1 are
 * preserved in r5/r4 exactly as the stock prologue does.
 */
.syntax unified
.thumb
.section .text

.balign 4
.global movie_cc_trampoline
.hidden movie_cc_trampoline
.thumb_func
movie_cc_trampoline:
#ifdef MOVIE_CC_TRACE
    /* Diagnostic build only: report the entry registers (printk cannot be used
     * after this point without disturbing the replay). */
    push {r0, r1, r2, r3, r12, lr}
    ldr r2, [sp, #20]
    ldr r12, =movie_cc_trace_hook
    ldr r12, [r12]
    cmp r12, #0
    beq 8f
    blx r12
8:
    pop {r0, r1, r2, r3, r12, lr}
#endif
    push.w {r4, r5, r6, lr}
    mov r5, r0
    mov r4, r1
    /* Evidence counters, read back only through the serial log; never used for
     * control flow. r2/r3/r12 are preserved because the stock entry does not
     * modify them before the BL, and the continuation (0x63d8fed4) relies on the
     * caller's scratch surviving the first callee. */
    push {r2, r3, r12}
    ldr r2, =movie_cc_hits
    ldr r3, [r2]
    adds r3, #1
    str r3, [r2]
    ldr r2, =movie_cc_ctx
    str r4, [r2]
    ldr r3, [r4, #12]           /* ctx + 0x0c: cc_out, the E9256 double buffer */
    ldr r3, [r3]
    ldr r2, =movie_cc_cc
    str r3, [r2]
    pop {r2, r3, r12}
    /* Stock callee, replayed absolutely. */
    movw r12, #MOVIE_CC_CALLEE_LO
    movt r12, #MOVIE_CC_CALLEE_HI
    add.w r12, r12, #1          /* Thumb bit: BLX Rm switches to ARM without it */
    blx r12
#ifdef MOVIE_CC_TRACE
    push {r0, r1, r2, r3, r12, lr}
    mov r1, r5
    ldr r2, [sp, #20]
    ldr r12, =movie_cc_trace_ret_hook
    ldr r12, [r12]
    cmp r12, #0
    beq 7f
    blx r12
7:
    pop {r0, r1, r2, r3, r12, lr}
#endif
#ifdef MOVIE_CC_TRACE
    push {r0, r1, r2, r3, r12, lr}
    mov r1, r4
    mov r2, r5
    ldr r12, =movie_cc_trace_resume_hook
    ldr r12, [r12]
    cmp r12, #0
    beq 6f
    blx r12
6:
    pop {r0, r1, r2, r3, r12, lr}
#endif
    mov r0, r5
    movw r12, #(MOVIE_CC_RESUME_THUMB & 0xffff)
    movt r12, #((MOVIE_CC_RESUME_THUMB >> 16) & 0xffff)
    bx r12

#ifdef MOVIE_CC_TRACE
.section .data
.balign 4
.global movie_cc_trace_hook
movie_cc_trace_hook: .word 0
.global movie_cc_trace_ret_hook
movie_cc_trace_ret_hook: .word 0
.global movie_cc_trace_resume_hook
movie_cc_trace_resume_hook: .word 0
#endif

.section .bss
.balign 4
.global movie_cc_hits
movie_cc_hits: .space 4
.global movie_cc_ctx
movie_cc_ctx: .space 4
.global movie_cc_cc
movie_cc_cc: .space 4

.section .note.GNU-stack,"",%progbits
