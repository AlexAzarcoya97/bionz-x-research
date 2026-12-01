/* Kernel-space installer for the movie CC dispatcher hook (BM-3.5, E9281).
 *
 * Route (docs/MOD_LOADER_V2_DESIGN.md, "Arrivederci kernel placement"):
 * user space reaches module_alloc through the ordinary module loader
 * (sys_init_module, ARM syscall 128; E0032 for im.elf, E0407a for
 * /sbin/insmod). The loader allocates this module's .text from the executable
 * module region (`modules : 0x5f000000 - 0x60000000`, kernel boot log), which
 * is the owned code allocation. init_module runs in SVC on that path, so it can
 * write the LIRO linear-map page at the dispatcher, which user space cannot
 * (E9280: section permission fault, USR).
 *
 * Publication: the dispatcher is 0x63d8fec6, ~81 MB from the module region, so
 * the entry cannot take a Thumb BL (+-16 MB). The 12-byte entry window is
 * replaced with MOVW/MOVT r12 + BLX r12 + NOP pointing at movie_cc_trampoline in
 * this module's .text. The replacement is not torn on this guest: the kernel
 * runs with CPUs 1..3 offline, so with IRQs disabled no other thread can be
 * executing the window while it is rewritten. On an SMP kernel this ordering is
 * not sufficient (E0201: stop_machine does not retire saved PCs either); that
 * case is marked UNKNOWN in the record, not claimed.
 *
 * Fail-closed: the 12 stock bytes, the trampoline range and the reconstructed
 * jump constant are verified before any write; the readback is verified after
 * the write and on mismatch the stock bytes are restored and -EIO returned.
 * Nothing falls back to the user-space loader or to a fixed address.
 */
typedef unsigned int u32;

#define MOVIE_CC_DISPATCH_VA 0x63d8fec6u
#define MOVIE_CC_RESUME_THUMB 0x63d8fed3u        /* dispatch + 12, Thumb bit set */
#define MODULE_TEXT_LO 0x5f000000u
#define MODULE_TEXT_HI 0x60000000u

/* Diagnostic seam: a build with MOVIE_CC_DIAG_EXPECT defines a different first
 * word so the precheck must refuse and write nothing (fail-closed receipt). */
#ifdef MOVIE_CC_DIAG_EXPECT
#define EXPECT_W0 MOVIE_CC_DIAG_EXPECT
#else
#define EXPECT_W0 STOCK_W0
#endif

#define STOCK_W0 0x4605b570u                     /* 70b5 0546: push {r4,r5,r6,lr}; mov r5,r0 */
#define STOCK_W1 0xf544460cu                     /* 0c46 44f5: mov r4,r1; bl (first half) */
#define STOCK_W2 0x4628faa4u                     /* a4fa 2846: bl (second half); mov r0,r5 */

extern int printk(const char *fmt, ...);
/* Exported by the kernel; GPL-only, hence `license=GPL` in .modinfo. This is
 * the kernel's own quiescence primitive: all other CPUs are stopped inside the
 * stopper before the 12-byte entry is rewritten. It does not retire saved PCs
 * of tasks that were preempted inside the window (E0201), which stays an
 * unverified constraint of the approach, not a claim. */
extern int stop_machine(int (*fn)(void *), void *data, const void *cpus);
extern void movie_cc_trampoline(void);
extern volatile u32 movie_cc_hits;
extern volatile u32 movie_cc_ctx;
extern volatile u32 movie_cc_cc;

/* APCS callers: keep the module free of kernel headers (same convention as the
 * E0403/E0407 helper modules). */
static inline void barrier_dsb(void)
{
    __asm__ volatile("dsb" ::: "memory");
}

static inline void barrier_isb(void)
{
    __asm__ volatile("isb" ::: "memory");
}

/* Data clean + invalidate the two lines holding the window, then invalidate the
 * whole I-cache and the branch predictor, as v7_coherent_kern_range does
 * (MOD_LOADER_V2_DESIGN.md, "Arrivederci kernel placement"). */
static void sync_window(u32 va)
{
    u32 line;

    for (line = va & ~31u; line <= ((va + 11u) & ~31u); line += 32u) {
        __asm__ volatile("mcr p15, 0, %0, c7, c14, 1" :: "r"(line) : "memory");
    }
    barrier_dsb();
    __asm__ volatile("mcr p15, 0, %0, c7, c5, 0" :: "r"(0u) : "memory");   /* ICIALLU */
    barrier_dsb();
    __asm__ volatile("mcr p15, 0, %0, c7, c5, 6" :: "r"(0u) : "memory");   /* BPIALL */
    barrier_dsb();
    barrier_isb();
}

static int window_matches(volatile const u32 *p, const u32 *want)
{
    int i;

    for (i = 0; i < 3; i++) {
        if (p[i] != want[i]) {
            return 0;
        }
    }
    return 1;
}

/* Thumb-2 instructions are stored as two halfwords, first halfword first, so
 * the word read from memory is the ARM encoding with the halfwords swapped. */
static u32 to_mem_word(u32 instr)
{
    return (instr << 16) | (instr >> 16);
}

/* MOVW/MOVT (T3) encoder: imm16 = imm4:i:imm3:imm8 (ARM ARM A8.8.102). The
 * 3.0.27 module loader has no R_ARM_THM_MOVW_ABS_NC (seen on the guest as
 * "unknown relocation: 47"), so the immediates are built at load time. */
static u32 mov_imm_instr(u32 imm16, int movt)
{
    u32 w = movt ? 0xf2c00000u : 0xf2400000u;

    w |= (imm16 & 0xf000u) << 4;        /* imm4 -> bits 19:16 */
    w |= ((imm16 >> 11) & 1u) << 26;    /* i    -> bit 26 */
    w |= ((imm16 & 0x0700u) >> 8) << 12; /* imm3 -> bits 14:12 */
    w |= 0x0c00u;                       /* Rd = r12 */
    w |= imm16 & 0x00ffu;               /* imm8 -> bits 7:0 */
    return w;
}

/* Decoder, used only for the fail-closed self-check before publishing. */
static u32 mov_imm_value(u32 mem)
{
    u32 w = to_mem_word(mem);

    return (((w >> 16) & 0xfu) << 12) | (((w >> 26) & 1u) << 11) |
           (((w >> 12) & 0x7u) << 8) | (w & 0xffu);
}

/* Runs with every other CPU stopped and IRQs disabled on this one: the only
 * publication that is safe for a 12-byte multi-instruction entry patch. */
static int publish_patch(void *data)
{
    const u32 *patch = (const u32 *)data;
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_DISPATCH_VA;

    dst[0] = patch[0];
    dst[1] = patch[1];
    barrier_dsb();
    dst[2] = patch[2];
    sync_window(MOVIE_CC_DISPATCH_VA);
    return 0;
}

static int restore_stock(void *data)
{
    const u32 stock[3] = { STOCK_W0, STOCK_W1, STOCK_W2 };
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_DISPATCH_VA;

    (void)data;
    dst[0] = stock[0];
    dst[1] = stock[1];
    barrier_dsb();
    dst[2] = stock[2];
    sync_window(MOVIE_CC_DISPATCH_VA);
    return 0;
}

static int install(void)
{
    static const u32 stock[3] = { EXPECT_W0, STOCK_W1, STOCK_W2 };
    static u32 patch[3];                /* read by publish_patch under stop_machine */
    u32 tramp = (u32)movie_cc_trampoline;
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_DISPATCH_VA;

    if (!window_matches(dst, stock)) {
        printk("FILMCC refuse: dispatcher is not stock\n");
        return -22;                                        /* -EINVAL */
    }
    if (((tramp & 1u) == 0u) || (tramp & ~1u) < MODULE_TEXT_LO ||
        (tramp & ~1u) >= MODULE_TEXT_HI) {
        printk("FILMCC refuse: trampoline %08x outside module text\n", tramp);
        return -22;
    }
    patch[0] = to_mem_word(mov_imm_instr(tramp & 0xffffu, 0));
    patch[1] = to_mem_word(mov_imm_instr(tramp >> 16, 1));
    patch[2] = to_mem_word(0x47e0bf00u);       /* blx r12 ; nop */
    /* Reconstruct the MOVW/MOVT constant and require the exact jump target. */
    {
        u32 v = (mov_imm_value(patch[1]) << 16) | mov_imm_value(patch[0]);

        if (v != tramp) {
            printk("FILMCC refuse: patch constant %08x != %08x\n", v, tramp);
            return -22;
        }
    }

    if (stop_machine(publish_patch, patch, 0) != 0) {
        printk("FILMCC refuse: stop_machine failed\n");
        return -5;                                         /* -EIO */
    }

    if (!window_matches(dst, patch)) {
        printk("FILMCC install readback mismatch, restoring\n");
        stop_machine(restore_stock, 0, 0);
        return -5;                                         /* -EIO */
    }
    return 0;
}

#ifdef MOVIE_CC_TRACE
extern void (*movie_cc_trace_hook)(u32, u32, u32);
extern void (*movie_cc_trace_ret_hook)(u32, u32, u32);
extern void (*movie_cc_trace_resume_hook)(u32, u32, u32);

void movie_cc_trace(u32 r0, u32 r1, u32 lr)
{
    static u32 n;

    if (n < 5) {
        n++;
        printk("FILMCC trc n=%u r0=%08x r1=%08x lr=%08x hits=%u\n",
               n, r0, r1, lr, movie_cc_hits);
    }
}

void movie_cc_trace_resume(u32 r0, u32 r4, u32 r5)
{
    static u32 n;

    if (n < 5) {
        n++;
        printk("FILMCC trs n=%u r0=%08x r4=%08x r5=%08x hits=%u\n",
               n, r0, r4, r5, movie_cc_hits);
    }
}

void movie_cc_trace_ret(u32 r0, u32 r5, u32 lr)
{
    static u32 n;

    if (n < 5) {
        n++;
        printk("FILMCC trr n=%u r0=%08x r5=%08x lr=%08x hits=%u ctx=%08x cc=%08x\n",
               n, r0, r5, lr, movie_cc_hits, movie_cc_ctx, movie_cc_cc);
    }
}
#endif

int init_module(void)
{
    u32 tramp = (u32)movie_cc_trampoline & ~1u;
    int rc = install();

    if (rc != 0) {
        printk("FILMCC init failed rc=%d\n", rc);
        return rc;
    }
#ifdef MOVIE_CC_TRACE
    movie_cc_trace_hook = movie_cc_trace;
    movie_cc_trace_ret_hook = movie_cc_trace_ret;
    movie_cc_trace_resume_hook = movie_cc_trace_resume;
#endif
    printk("FILMCC init ok dispatch=%08x tramp=%08x resume=%08x hits=%08x\n",
           MOVIE_CC_DISPATCH_VA, tramp, MOVIE_CC_RESUME_THUMB, (u32)&movie_cc_hits);
    return 0;
}

void cleanup_module(void)
{
    static const u32 stock[3] = { STOCK_W0, STOCK_W1, STOCK_W2 };
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_DISPATCH_VA;

    stop_machine(restore_stock, 0, 0);
    printk("FILMCC restore hits=%u ctx=%08x cc=%08x ok=%d\n",
           movie_cc_hits, movie_cc_ctx, movie_cc_cc,
           window_matches(dst, stock));
}
