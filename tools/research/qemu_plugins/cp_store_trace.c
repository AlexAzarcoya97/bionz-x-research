/*
 * cp_store_trace: TCG-level store observer for the A6700 CP research machine.
 *
 * Purpose (E9301 section 12): log every guest store whose written value has the low
 * halfword 0x003D while the guest executes the CP init-sequence span [lo, hi) or any
 * code it calls before reaching hi. The span is tracked in time: the window opens when
 * the vCPU executes the instruction at lo and closes when it executes the instruction
 * at hi, so callees run inside the window are covered.
 *
 * Observer-free: QEMU TCG plugin callbacks only. No gdbstub, no breakpoints, no guest
 * memory writes. Reads are the store value QEMU already has (qemu_plugin_mem_get_value).
 *
 * Arguments (key=value, all optional):
 *   out=PATH      output log (default ./cp_store_trace.log)
 *   lo=HEX        window entry PC (default 0x4aaf3c)
 *   hi=HEX        window exit PC  (default 0x4ab2de)
 *   val=HEX       value to match in the low 16 bits (default 0x3d)
 *   maxlog=N      max log lines for stores outside the window (default 200)
 *
 * Build: clang -bundle -undefined dynamic_lookup -fPIC -O2 -I<qemu>/include/qemu
 *        -o cp_store_trace.so cp_store_trace.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define MAX_VCPU 64

static FILE *out;
static uint64_t lo = 0x4aaf3cULL, hi = 0x4ab2deULL, want = 0x3dULL;
static uint64_t maxlog = 200;
static unsigned char in_window[MAX_VCPU];
static uint64_t win_enter[MAX_VCPU], win_exit[MAX_VCPU];
static uint64_t n_store_in, n_hit_in, n_hit_out, n_hit_byte_in, n_logged_out;

static void on_enter(unsigned int vcpu, void *ud)
{
    (void)ud;
    if (vcpu < MAX_VCPU) {
        in_window[vcpu] = 1;
        win_enter[vcpu]++;
    }
    fprintf(out, "WINDOW enter vcpu=%u\n", vcpu);
    fflush(out);
}

static void on_leave(unsigned int vcpu, void *ud)
{
    (void)ud;
    if (vcpu < MAX_VCPU) {
        in_window[vcpu] = 0;
        win_exit[vcpu]++;
    }
    fprintf(out, "WINDOW leave vcpu=%u\n", vcpu);
    fflush(out);
}

static void on_mem(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr,
                   void *ud)
{
    uint64_t pc = (uint64_t)(uintptr_t)ud;
    unsigned int shift;
    uint64_t low;
    int inw;
    qemu_plugin_mem_value v;

    if (!qemu_plugin_mem_is_store(info)) {
        return;
    }
    shift = qemu_plugin_mem_size_shift(info);
    v = qemu_plugin_mem_get_value(info);
    switch (v.type) {
    case QEMU_PLUGIN_MEM_VALUE_U8:  low = v.data.u8; break;
    case QEMU_PLUGIN_MEM_VALUE_U16: low = v.data.u16; break;
    case QEMU_PLUGIN_MEM_VALUE_U32: low = v.data.u32; break;
    case QEMU_PLUGIN_MEM_VALUE_U64: low = v.data.u64; break;
    default: low = v.data.u128.low; break;
    }
    inw = vcpu < MAX_VCPU ? in_window[vcpu] : 0;
    if (inw) {
        n_store_in++;
    }
    if ((low & 0xffffULL) != want) {
        return;
    }
    if (shift == 0) {
        /* byte store: the low byte is 0x3d, the halfword is not written */
        if ((low & 0xffULL) != (want & 0xffULL)) {
            return;
        }
        if (inw) {
            n_hit_byte_in++;
        }
    }
    if (inw) {
        n_hit_in++;
    } else {
        n_hit_out++;
        if (n_logged_out >= maxlog) {
            return;
        }
        n_logged_out++;
    }
    fprintf(out, "HIT in=%d vcpu=%u pc=0x%08llx addr=0x%08llx width=%u value=0x%llx\n",
            inw, vcpu, (unsigned long long)pc, (unsigned long long)vaddr,
            1u << shift, (unsigned long long)low);
    fflush(out);
}

static void on_tb(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    size_t i;

    (void)id;
    for (i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t vaddr = qemu_plugin_insn_vaddr(insn);

        if (vaddr == lo) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_enter,
                                                   QEMU_PLUGIN_CB_NO_REGS, NULL);
        }
        if (vaddr == hi) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, on_leave,
                                                   QEMU_PLUGIN_CB_NO_REGS, NULL);
        }
        qemu_plugin_register_vcpu_mem_cb(insn, on_mem, QEMU_PLUGIN_CB_NO_REGS,
                                         QEMU_PLUGIN_MEM_W,
                                         (void *)(uintptr_t)vaddr);
    }
}

static void on_exit(qemu_plugin_id_t id, void *ud)
{
    unsigned int c;
    (void)id;
    (void)ud;
    for (c = 0; c < MAX_VCPU; c++) {
        if (win_enter[c] || win_exit[c]) {
            fprintf(out, "SUMMARY vcpu=%u window_enter=%llu window_leave=%llu\n", c,
                    (unsigned long long)win_enter[c], (unsigned long long)win_exit[c]);
        }
    }
    fprintf(out, "SUMMARY stores_in_window=%llu hits_in_window=%llu "
                 "byte_hits_in_window=%llu hits_outside=%llu\n",
            (unsigned long long)n_store_in, (unsigned long long)n_hit_in,
            (unsigned long long)n_hit_byte_in, (unsigned long long)n_hit_out);
    fclose(out);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info, int argc,
                                           char **argv)
{
    const char *path = "cp_store_trace.log";
    int i;

    (void)info;
    for (i = 0; i < argc; i++) {
        char *a = argv[i];
        if (!strncmp(a, "out=", 4)) {
            path = a + 4;
        } else if (!strncmp(a, "lo=", 3)) {
            lo = strtoull(a + 3, NULL, 16);
        } else if (!strncmp(a, "hi=", 3)) {
            hi = strtoull(a + 3, NULL, 16);
        } else if (!strncmp(a, "val=", 4)) {
            want = strtoull(a + 4, NULL, 16) & 0xffffULL;
        } else if (!strncmp(a, "maxlog=", 7)) {
            maxlog = strtoull(a + 7, NULL, 10);
        } else {
            fprintf(stderr, "cp_store_trace: unknown argument %s\n", a);
            return -1;
        }
    }
    out = fopen(path, "w");
    if (!out) {
        fprintf(stderr, "cp_store_trace: cannot open %s\n", path);
        return -1;
    }
    fprintf(out, "CONFIG lo=0x%llx hi=0x%llx val=0x%llx\n", (unsigned long long)lo,
            (unsigned long long)hi, (unsigned long long)want);
    fflush(out);
    qemu_plugin_register_vcpu_tb_trans_cb(id, on_tb);
    qemu_plugin_register_atexit_cb(id, on_exit, NULL);
    return 0;
}
