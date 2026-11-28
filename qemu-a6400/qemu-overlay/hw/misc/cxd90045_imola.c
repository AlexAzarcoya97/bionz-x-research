/*
 * Sony CXD90045 IMOLA H.264/HEVC Video Codec Subsystem (HLE)
 *
 * Opt-in model (enabled only when movie-codec-hle=on) for:
 *   - 0xF4000000..0xF4006FFF: IMOLA Host<->VCD mailbox, reset, and IRQ
 *     controller (GIC SPI 26 = INTID 58, av-cam IRQ table 0x645045d8).
 *   - 0xF3850000..0xF3854FFF: IMOLA VCD register bank (read-back with
 *     +0x0700/+0x07c8..+0x07ec polled zero for av-cam 0x63751f98).
 *
 * Copyright (c) 2026
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "system/address-spaces.h"
#include "hw/core/irq.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/sysbus.h"
#include "qemu/log.h"
#include "qemu/timer.h"

#define TYPE_CXD90045_IMOLA "cxd90045-imola"
OBJECT_DECLARE_SIMPLE_TYPE(CxdImolaState, CXD90045_IMOLA)

#define IMOLA_HOST_SIZE  0x7000u
#define IMOLA_VCD_SIZE   0x5000u
#define IMOLA_CORES      4u
#define IMOLA_RES_QSIZE  16u

typedef struct ImolaResItem {
    uint8_t pkt[64];
    uint32_t ring_pa;
} ImolaResItem;

struct CxdImolaState {
    SysBusDevice parent_obj;
    MemoryRegion host_iomem;
    MemoryRegion vcd_iomem;
    qemu_irq irq;
    QEMUTimer *boot_timer;
    QEMUTimer *res_timer;

    uint32_t vcd_rst;       /* +0x0080 (1 = held in reset, 0 = running) */
    uint32_t vcd_cpu_ofs;   /* +0x0088 */
    uint32_t vcd_cfg84;     /* +0x0084 */
    uint32_t packet_ofs;    /* +0x0090 */
    uint32_t boot_param[2]; /* +0x5000, +0x5004 */

    uint32_t mbox_doorbell[IMOLA_CORES]; /* +0x4000..+0x400c */
    uint32_t mbox_res_ack[IMOLA_CORES];  /* +0x4010..+0x401c */
    uint32_t mbox_cmd_ack[IMOLA_CORES];  /* +0x4020..+0x402c */
    uint32_t mbox_vcd2host[IMOLA_CORES]; /* +0x4030..+0x403c */

    uint32_t irq_status;    /* +0x4200 / +0x4208 */
    uint32_t irq_mask;      /* +0x4204 */
    uint32_t reg4104;       /* +0x4104 */

    uint8_t next_ch_id;
    uint32_t cmd_count;
    uint32_t io_log_count;
    uint32_t res_write_idx[IMOLA_CORES];
    ImolaResItem res_q[IMOLA_CORES][IMOLA_RES_QSIZE];
    uint8_t res_q_head[IMOLA_CORES];
    uint8_t res_q_tail[IMOLA_CORES];
    uint8_t res_q_count[IMOLA_CORES];
    bool res_inflight[IMOLA_CORES];

    uint32_t vcd_regs[IMOLA_VCD_SIZE >> 2];
};

static uint32_t imola_to_pa(uint32_t addr)
{
    /* Convert uncached AHB alias 0xA0000000..0xBFFFFFFF to RAM1 PA 0x80000000.. */
    if (addr >= 0xA0000000u && addr < 0xC0000000u) {
        return addr - 0x20000000u;
    }
    return addr;
}

static bool imola_ram_ok(uint32_t pa, size_t len)
{
    if (pa >= 0x80000000u && pa <= 0xBF800000u - len) {
        return true;
    }
    if (pa >= 0x01000000u && pa <= 0x40000000u - len) {
        return true;
    }
    return false;
}

static void imola_update_irq(CxdImolaState *s)
{
    bool active = (s->irq_status & s->irq_mask) != 0;
    qemu_set_irq(s->irq, active);
}

static void imola_res_tick(void *opaque)
{
    CxdImolaState *s = opaque;

    for (unsigned core = 0; core < IMOLA_CORES; core++) {
        if (s->res_inflight[core] || s->res_q_count[core] == 0) {
            continue;
        }
        ImolaResItem item = s->res_q[core][s->res_q_head[core]];
        s->res_q_head[core] = (s->res_q_head[core] + 1u) % IMOLA_RES_QSIZE;
        s->res_q_count[core]--;
        s->res_inflight[core] = true;

        uint32_t idx = s->res_write_idx[core] & 0xFFu;
        s->res_write_idx[core] = (idx + 1u) & 0xFFu;
        uint32_t slot_pa = item.ring_pa + idx * 64u;
        if (item.ring_pa && imola_ram_ok(slot_pa, 64u)) {
            address_space_write(&address_space_memory, slot_pa,
                                MEMTXATTRS_UNSPECIFIED, item.pkt, 64u);
        }
        s->mbox_vcd2host[core] = 0x20000000u | idx;
        s->irq_status |= (0x10u << core);
        qemu_log_mask(LOG_UNIMP,
                      "cxd90045.imola: res_done core=%u idx=%u type=0x%02x slot=0x%08x\n",
                      core, idx, item.pkt[2], slot_pa);
    }
    imola_update_irq(s);
}

static void imola_queue_res(CxdImolaState *s, unsigned core, uint32_t res_ring_pa,
                            const uint8_t pkt[64])
{
    if (s->res_q_count[core] >= IMOLA_RES_QSIZE) {
        return;
    }
    uint8_t tail = s->res_q_tail[core];
    memcpy(s->res_q[core][tail].pkt, pkt, 64u);
    s->res_q[core][tail].ring_pa = res_ring_pa;
    s->res_q_tail[core] = (tail + 1u) % IMOLA_RES_QSIZE;
    s->res_q_count[core]++;
    if (!s->res_inflight[core]) {
        timer_mod(s->res_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 200 * SCALE_US);
    }
}

static void imola_boot_tick(void *opaque)
{
    CxdImolaState *s = opaque;

    memset(s->res_write_idx, 0, sizeof(s->res_write_idx));
    s->mbox_vcd2host[0] = 0x80000000u; /* bit 31: [IMLINT]BOOTED */
    s->irq_status |= 0x10u;            /* slot[0] mask */
    qemu_log_mask(LOG_UNIMP,
                  "cxd90045.imola: boot_done IRQ58 (status=0x%08x mask=0x%08x)\n",
                  s->irq_status, s->irq_mask);
    imola_update_irq(s);
}

static void imola_handle_doorbell(CxdImolaState *s, unsigned core, uint32_t val)
{
    s->mbox_doorbell[core] = val;
    if ((val & 0x80000000u) == 0) {
        return;
    }

    uint32_t hdr_pa = imola_to_pa(s->packet_ofs) + 0xC0u;
    uint8_t cmd[64] = {0};
    uint32_t cmd_slot_pa = 0;
    uint32_t res_slot_pa = 0;

    if (s->packet_ofs && imola_ram_ok(hdr_pa, 0x40)) {
        uint8_t hdr[0x40];
        address_space_read(&address_space_memory, hdr_pa,
                           MEMTXATTRS_UNSPECIFIED, hdr, sizeof(hdr));
        cmd_slot_pa = imola_to_pa(ldl_le_p(hdr + 0x18 + core * 8));
        res_slot_pa = imola_to_pa(ldl_le_p(hdr + 0x1C + core * 8));
        if (imola_ram_ok(cmd_slot_pa, sizeof(cmd))) {
            address_space_read(&address_space_memory, cmd_slot_pa,
                               MEMTXATTRS_UNSPECIFIED, cmd, sizeof(cmd));
        }
    }

    uint8_t op = cmd[1];
    s->cmd_count++;
    if (s->cmd_count <= 32) {
        qemu_log_mask(LOG_UNIMP,
                      "cxd90045.imola: cmd #%u core=%u op=0x%02x "
                      "pkt=[%02x %02x %02x %02x %02x %02x %02x %02x] "
                      "w0=0x%08x w1=0x%08x w2=0x%08x w3=0x%08x "
                      "w4=0x%08x w5=0x%08x w6=0x%08x w7=0x%08x\n",
                      s->cmd_count, core, op,
                      cmd[0], cmd[1], cmd[2], cmd[3],
                      cmd[4], cmd[5], cmd[6], cmd[7],
                      ldl_le_p(cmd + 8), ldl_le_p(cmd + 12),
                      ldl_le_p(cmd + 16), ldl_le_p(cmd + 20),
                      ldl_le_p(cmd + 24), ldl_le_p(cmd + 28),
                      ldl_le_p(cmd + 32), ldl_le_p(cmd + 36));
    }

    if (op == 0x0Fu) {
        /* ImolaCreateCh: bits[23:16] = channel id (non-zero), low16 = 0 (OK) */
        uint8_t ch = s->next_ch_id;
        s->next_ch_id = (ch >= 15u) ? 1u : (ch + 1u);
        s->mbox_cmd_ack[core] = ((uint32_t)ch << 16);
    } else {
        /* low16 = 0 (OK), upper16 != 0 so polling loop exits */
        s->mbox_cmd_ack[core] = 0x00010000u;
    }

    if (op == 0x0Du) {
        uint8_t res[64] = {0};
        res[0] = (uint8_t)core;
        res[1] = op;
        res[2] = 0x0Eu; /* IMOLA_INIT_DONE */
        res[3] = cmd[3];
        imola_queue_res(s, core, res_slot_pa, res);
    }
}

static uint64_t imola_host_read(void *opaque, hwaddr off, unsigned size)
{
    CxdImolaState *s = opaque;
    uint32_t v = 0;

    if (off == 0x0080) {
        v = s->vcd_rst;
    } else if (off == 0x0084) {
        v = s->vcd_cfg84;
    } else if (off == 0x0088) {
        v = s->vcd_cpu_ofs;
    } else if (off == 0x0090) {
        v = s->packet_ofs;
    } else if (off >= 0x4000 && off < 0x4010) {
        v = s->mbox_doorbell[(off - 0x4000) >> 2];
    } else if (off >= 0x4010 && off < 0x4020) {
        v = s->mbox_res_ack[(off - 0x4010) >> 2];
    } else if (off >= 0x4020 && off < 0x4030) {
        v = s->mbox_cmd_ack[(off - 0x4020) >> 2];
    } else if (off >= 0x4030 && off < 0x4040) {
        unsigned core = (off - 0x4030) >> 2;
        v = s->mbox_vcd2host[core];
        if (s->irq_status & (0x10u << core)) {
            s->irq_status &= ~(0x10u << core);
            imola_update_irq(s);
        }
    } else if (off == 0x4104) {
        v = s->reg4104;
    } else if (off == 0x4200) {
        v = s->irq_status & s->irq_mask;
    } else if (off == 0x4204) {
        v = s->irq_mask;
    } else if (off == 0x4208) {
        v = s->irq_status;
    } else if (off == 0x5000) {
        v = s->boot_param[0];
    } else if (off == 0x5004) {
        v = s->boot_param[1];
    }
    uint32_t ret = v & (size >= 4 ? 0xFFFFFFFFu : ((1u << (size * 8)) - 1u));
    if (s->io_log_count < 64) {
        s->io_log_count++;
        qemu_log_mask(LOG_UNIMP,
                      "cxd90045.imola: rd +0x%04" HWADDR_PRIx " (%u) -> 0x%08x\n",
                      off, size, ret);
    }
    return ret;
}

static void imola_host_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    CxdImolaState *s = opaque;
    uint32_t v = (uint32_t)val;

    if (s->io_log_count < 64) {
        s->io_log_count++;
        qemu_log_mask(LOG_UNIMP,
                      "cxd90045.imola: wr +0x%04" HWADDR_PRIx " (%u) = 0x%08x\n",
                      off, size, v);
    }

    if (off == 0x0080) {
        s->vcd_rst = v;
        if (v == 0) {
            timer_mod(s->boot_timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 500 * SCALE_US);
        }
    } else if (off == 0x0084) {
        s->vcd_cfg84 = v;
    } else if (off == 0x0088) {
        s->vcd_cpu_ofs = v;
    } else if (off == 0x0090) {
        s->packet_ofs = v;
    } else if (off >= 0x4000 && off < 0x4010) {
        imola_handle_doorbell(s, (off - 0x4000) >> 2, v);
    } else if (off >= 0x4010 && off < 0x4020) {
        unsigned core = (off - 0x4010) >> 2;
        s->mbox_res_ack[core] = v;
        s->res_inflight[core] = false;
        if (s->res_q_count[core] > 0) {
            timer_mod(s->res_timer,
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 100 * SCALE_US);
        }
    } else if (off >= 0x4020 && off < 0x4030) {
        s->mbox_cmd_ack[(off - 0x4020) >> 2] = v;
    } else if (off >= 0x4030 && off < 0x4040) {
        unsigned core = (off - 0x4030) >> 2;
        s->mbox_vcd2host[core] = v;
        if (v == 0) {
            s->irq_status &= ~(0x10u << core);
            imola_update_irq(s);
        }
    } else if (off == 0x4104) {
        s->reg4104 = v;
    } else if (off == 0x4204) {
        s->irq_mask = v;
        imola_update_irq(s);
    } else if (off == 0x5000) {
        s->boot_param[0] = v;
    } else if (off == 0x5004) {
        s->boot_param[1] = v;
    }
    (void)size;
}

static const MemoryRegionOps imola_host_ops = {
    .read = imola_host_read,
    .write = imola_host_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 4,
    .impl.max_access_size = 4,
};

static uint64_t imola_vcd_read(void *opaque, hwaddr off, unsigned size)
{
    CxdImolaState *s = opaque;
    hwaddr w = off & ~3ULL;

    if (w == 0x0700 || w == 0x07c8 || w == 0x07cc ||
        w == 0x07d0 || w == 0x07d4 || w == 0x07e8 || w == 0x07ec) {
        return 0;
    }
    if (w < IMOLA_VCD_SIZE) {
        uint32_t v = s->vcd_regs[w >> 2];
        return (v >> ((off & 3u) * 8u)) &
               (size >= 4 ? 0xFFFFFFFFu : ((1u << (size * 8u)) - 1u));
    }
    return 0;
}

static void imola_vcd_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    CxdImolaState *s = opaque;
    hwaddr w = off & ~3ULL;

    if (w < IMOLA_VCD_SIZE) {
        uint32_t mask = (size >= 4) ? 0xFFFFFFFFu
                                    : (((1u << (size * 8u)) - 1u) << ((off & 3u) * 8u));
        uint32_t v = ((uint32_t)val << ((off & 3u) * 8u)) & mask;
        s->vcd_regs[w >> 2] = (s->vcd_regs[w >> 2] & ~mask) | v;
    }
}

static const MemoryRegionOps imola_vcd_ops = {
    .read = imola_vcd_read,
    .write = imola_vcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void cxd90045_imola_reset(DeviceState *dev)
{
    CxdImolaState *s = CXD90045_IMOLA(dev);

    timer_del(s->boot_timer);
    timer_del(s->res_timer);
    qemu_set_irq(s->irq, 0);
    s->vcd_rst = 1;
    s->vcd_cpu_ofs = 0;
    s->vcd_cfg84 = 0;
    s->packet_ofs = 0;
    s->boot_param[0] = 0;
    s->boot_param[1] = 0;
    memset(s->mbox_doorbell, 0, sizeof(s->mbox_doorbell));
    memset(s->mbox_res_ack, 0, sizeof(s->mbox_res_ack));
    memset(s->mbox_cmd_ack, 0, sizeof(s->mbox_cmd_ack));
    memset(s->mbox_vcd2host, 0, sizeof(s->mbox_vcd2host));
    s->irq_status = 0;
    s->irq_mask = 0;
    s->reg4104 = 0;
    s->next_ch_id = 1;
    s->cmd_count = 0;
    s->io_log_count = 0;
    memset(s->res_write_idx, 0, sizeof(s->res_write_idx));
    memset(s->res_q, 0, sizeof(s->res_q));
    memset(s->res_q_head, 0, sizeof(s->res_q_head));
    memset(s->res_q_tail, 0, sizeof(s->res_q_tail));
    memset(s->res_q_count, 0, sizeof(s->res_q_count));
    memset(s->res_inflight, 0, sizeof(s->res_inflight));
    memset(s->vcd_regs, 0, sizeof(s->vcd_regs));
}

static void cxd90045_imola_realize(DeviceState *dev, Error **errp)
{
    CxdImolaState *s = CXD90045_IMOLA(dev);

    sysbus_init_irq(SYS_BUS_DEVICE(dev), &s->irq);
    memory_region_init_io(&s->host_iomem, OBJECT(dev), &imola_host_ops, s,
                          "cxd90045.imola-host", IMOLA_HOST_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->host_iomem);
    memory_region_init_io(&s->vcd_iomem, OBJECT(dev), &imola_vcd_ops, s,
                          "cxd90045.imola-vcd", IMOLA_VCD_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->vcd_iomem);
    s->boot_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, imola_boot_tick, s);
    s->res_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, imola_res_tick, s);
    (void)errp;
}

static void cxd90045_imola_unrealize(DeviceState *dev)
{
    CxdImolaState *s = CXD90045_IMOLA(dev);

    timer_free(s->boot_timer);
    timer_free(s->res_timer);
}

static void cxd90045_imola_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->realize = cxd90045_imola_realize;
    dc->unrealize = cxd90045_imola_unrealize;
    device_class_set_legacy_reset(dc, cxd90045_imola_reset);
    (void)data;
}

static const TypeInfo cxd90045_imola_info = {
    .name = TYPE_CXD90045_IMOLA,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(CxdImolaState),
    .class_init = cxd90045_imola_class_init,
};

static void cxd90045_imola_register_types(void)
{
    type_register_static(&cxd90045_imola_info);
}

type_init(cxd90045_imola_register_types)
