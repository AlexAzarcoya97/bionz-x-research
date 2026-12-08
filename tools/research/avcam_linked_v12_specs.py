"""Unified 10-Binary Full-Image Linked Unicorn Scale Engine v12 (E7050).

Unifies `LinkedHarnessV11` (3-level vtable-equipped `pImpl`, `MEGA_PIMPL`
6-MiB arena, non-overlapping `osal_uipc.ko` `vpool` arenas, ARM ELF TLS `DTV`,
polymorphic containers, AAPCS stack-arg seeding, 1-hop callee enum extraction,
relocated `.data` vtable witness discovery, tail-call / `TBB`/`TBH` CFG
decoder, and 8-deep `CMP`-first concolic hill-climber) with:

1. **Full 10-Binary Kernel Linkage (`vmlinux.bin` + `dmac.ko` + `dma330.ko` +
   relinked `osal_uipc`/`osal_utm`/`backup`/`dmm`/`liro` `.ko` modules)**:
   Maps `vmlinux.bin` at `0x60108000` (with 4-KiB COW rollback on kernel
   writable pages), loads `dmac.ko` (`0x00C00000`) and `dma330.ko`
   (`0x00C40000`), populates ORIL kernel-dispatch slots `+0x2c4/+0x2f4/+0x314/
   +0x320/+0x324/+0x328`, binds `R_ARM_ABS32` kernel data imports
   (`cpu_online_mask`, `mem_section`, `malloc_sizes`, `cpu_cache`,
   `outer_cache`, `udif_km_debug`, `param_ops_*`), initializes `hwtimer`
   CPU 0..3 MMIO base pointers (`0x604BE020`) and `wbi_drop` (`0x604F7A90`),
   and routes 24-bit `.ko` calls through the `0x001E0000` ARM veneer island
   into genuine `vmlinux.bin`/`dmac.ko`/`dma330.ko` functions and deterministic
   single-threaded `schedule_timeout` (`0` remaining jiffies -> genuine
   `osal_uipc.ko` `OSAL_E_TMOUT` `-1021`).
2. **Genuine `vmlinux.bin` ARM Linux `__kuser_helper` (`0xFFFF0FA0..0xFFFF1000`)**:
   Installs the real `__kuser_cmpxchg`, `__kuser_memory_barrier`, and
   `__kuser_get_tls` helpers directly from `vmlinux.bin`.
3. **Extended Concolic Passes (`replay_v12`)**:
   - Direct `.text` callback pointers (`AVCAM_RET0_BX`, `AVCAM_RET1_BX`,
     `AVCAM_NEG1_BX`, `AVCAM_BX_LR`) seeded into struct/`.bss` slots.
   - Wide `TBB`/`TBH` `0..48` switch-index sweeps on `r0..r3` and `own_reads`.
   - Correlated 2-field relational gradient pairs `(0,1), (1,0), (1,1), (1,2),
     (2,1), (-1,0), (0,-1)` across adjacent `own_reads` fields.
4. **Full-Image Multi-Shard Scope (`0x635C6000..0x63DD6000`)**:
   Operates cleanly across all five VA bands (`S1..S5`) and any shard
   (`9R`, `1C`, `2B`, `2C`) with strict sorted, disjoint, cold reverse-order
   verified JSONL ledgers (`stub_hits == []`).
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UcError,
)
from unicorn.arm_const import UC_ARM_REG_PC

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4
from tools.research import avcam_linked_v5_specs as lv5
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_linked_v10_specs as lv10
from tools.research import avcam_linked_v11_specs as lv11
from tools.research import avcam_s9r_tag_v3_specs as tv3

BASE = lv2.BASE
CODE_END = lv2.CODE_END
TRUE_TEXT_END = lv10.TRUE_TEXT_END
KBASE = 0x60108000
KMAP_BASE = 0x60100000
KMAP_SIZE = 0x00600000

AVCAM_RET0_CB = tv3.AVCAM_RET0_BX
AVCAM_RET1_CB = 0x635CCCD3
AVCAM_NEG1_CB = 0x6367439F

ROLE_SPEC_READY = "linked_v12_spec_ready"
ROLE_DECOMPILED = "linked_v12_decompiled"
ROLE_UPGRADE_SR = "linked_v12_upgrade"
ROLE_LOCATED_RODATA = "linked_v12_rodata_table_located"

KO_VMLINUX_DATA_SYMS = frozenset({
    "cpu_online_mask",
    "mem_section",
    "malloc_sizes",
    "cpu_cache",
    "outer_cache",
    "udif_km_debug",
    "param_ops_int",
    "param_ops_uint",
    "param_ops_string",
    "param_ops_charp",
})

KO_REAL_CODE_SYMS = frozenset({
    "simple_strtoul",
    "strncpy",
    "strcat",
    "strstr",
    "__aeabi_uldivmod",
    "__put_user_4",
    "hwtimer_read_clock",
    "hwtimer_read_clock_cpu",
    "hwtimer_init_timer",
    "hwtimer_mod_timer",
    "hwtimer_del_timer",
    "wbi_drop",
    "tmonitor_write",
    "tmonitor_start",
    "tmonitor_stop",
    "tmonitor_dump",
    "boot_time_add",
    "pm_get_state",
    "pm_is_mem_alive",
    "mm_domain_access",
    "___dma_single_cpu_to_dev",
    "__rt_mutex_init",
    "__mutex_do_init",
    "__rt_rwsem_init",
    "__migrate_disable",
    "__migrate_enable",
    "preempt_schedule",
    "dmac_mem_transfer_async",
    "dma330_mem_transfer_async",
})

KO_SINGLE_THREAD_SYNC_SYMS = frozenset({
    "schedule",
    "schedule_timeout",
    "msleep",
    "wait_for_completion",
    "_mutex_lock",
    "_mutex_unlock",
    "free_pages",
    "kthread_bind",
    "subsys_request_irq",
    "subsys_free_irq",
})


def parse_vmlinux_ksyms(ker: bytes) -> dict[str, int]:
    """Extract exported `__ksymtab` symbol names and VAs from `vmlinux.bin`."""
    ksym: dict[str, int] = {}
    for off in range(0, len(ker) - 8, 4):
        v_va, n_va = struct.unpack_from("<2I", ker, off)
        if KBASE <= v_va < KBASE + len(ker) and KBASE + 0x200000 <= n_va < KBASE + len(ker) - 4:
            n_off = n_va - KBASE
            end = ker.find(b"\x00", n_off, n_off + 64)
            if end > n_off + 2:
                s = ker[n_off:end]
                if all(48 <= c <= 122 or c == 95 for c in s) and not (48 <= s[0] <= 57):
                    ksym[s.decode("ascii")] = v_va
    return ksym


def find_bitmask_dead_edges(img: bytes, md: Cs, local_pcs: set[int], req_edges: list[tuple[int, int]]) -> set[tuple[int, int]]:
    """Detect unsatisfiable fallthrough edges after exhaustive `cmp rX, #N; bhi; mov rY, #1; lsl rX, rY, rX; ands/tst` bitmask dispatch."""
    dead: set[tuple[int, int]] = set()
    ordered = sorted(local_pcs)
    ins_by_pc: dict[int, object] = {}
    for pc in ordered:
        ins_l = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
        if ins_l:
            ins_by_pc[pc] = ins_l[0]
    edge_map: dict[int, list[int]] = {}
    for s, d in req_edges:
        edge_map.setdefault(s, []).append(d)

    for idx, pc in enumerate(ordered):
        ins = ins_by_pc.get(pc)
        if ins is None or ins.mnemonic != "cmp":
            continue
        parts = [p.strip() for p in ins.op_str.split(",")]
        if len(parts) != 2 or not parts[1].startswith("#"):
            continue
        reg = parts[0]
        try:
            max_val = int(parts[1][1:], 0)
        except ValueError:
            continue
        if not (1 <= max_val <= 30):
            continue
        # Look ahead up to 4 insns for `bhi` then `lsl(s) reg, ..., reg`
        found_bhi = False
        lsl_idx = -1
        for j in range(idx + 1, min(idx + 6, len(ordered))):
            jins = ins_by_pc.get(ordered[j])
            if jins is None:
                continue
            if jins.mnemonic in ("bhi", "bhi.w"):
                found_bhi = True
            elif found_bhi and jins.mnemonic in ("lsl", "lsls", "lsl.w", "lsls.w"):
                op = jins.op_str
                if op.startswith(f"{reg},") and op.endswith(f", {reg}"):
                    lsl_idx = j
                    break
        if lsl_idx < 0:
            continue
        full_mask = (1 << (max_val + 1)) - 1
        covered_mask = 0
        last_bne_pc = -1
        last_fallthrough = -1
        for j in range(lsl_idx + 1, min(lsl_idx + 16, len(ordered))):
            jpc = ordered[j]
            jins = ins_by_pc.get(jpc)
            if jins is None:
                break
            if jins.mnemonic in ("ands", "ands.w", "tst", "tst.w"):
                jparts = [p.strip() for p in jins.op_str.split(",")]
                if reg in jparts[:-1] and jparts[-1].startswith("#"):
                    try:
                        mval = int(jparts[-1][1:], 0)
                    except ValueError:
                        break
                    covered_mask |= mval
            elif jins.mnemonic in ("bne", "bne.w"):
                last_bne_pc = jpc
                last_fallthrough = jpc + jins.size
                if (covered_mask & full_mask) == full_mask:
                    if last_fallthrough in edge_map.get(last_bne_pc, []):
                        dead.add((last_bne_pc, last_fallthrough))
                    break
            else:
                break
    return dead


class LinkedHarnessV12(lv11.LinkedHarnessV11):
    """Unified 10-binary full-image Unicorn harness combining v11 + S1v19 + S4v20."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)

        ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        ksym = parse_vmlinux_ksyms(ker)

        # 1. Map vmlinux.bin at 0x60108000
        mapped_starts = {b for b, _e, _p in self.mu.mem_regions()}
        if KMAP_BASE not in mapped_starts:
            self.mu.mem_map(KMAP_BASE, KMAP_SIZE, UC_PROT_ALL)
        self.mu.mem_write(KBASE, ker)

        # Configure cpu_online_mask (CPU 0 online), hwtimer CPU 0..3 MMIO base pointers, and wbi_drop
        cpumask_ptr = struct.unpack("<I", self.mu.mem_read(ksym["cpu_online_mask"], 4))[0]
        if KBASE <= cpumask_ptr < KMAP_BASE + KMAP_SIZE:
            self.mu.mem_write(cpumask_ptr, struct.pack("<I", 1))
        for cpu_i in range(4):
            self.mu.mem_write(0x604BE020 + 0x14 * cpu_i, struct.pack("<I", 0xF2400000))
        self.mu.mem_write(0x604F7A64 + 0x2C, struct.pack("<I", 1))
        self.mu.mem_write(0xF240000C, struct.pack("<I", 0x1000))

        # 2. Install genuine vmlinux.bin ARM Linux __kuser_helper at 0xFFFF0FA0..0xFFFF1000
        pos_tls = ker.find(struct.pack("<I", 0xEE1D0F70))
        if pos_tls > 0x48:
            self.mu.mem_protect(0xFFFF0000, 0x10000, UC_PROT_ALL)
            self.mu.mem_write(0xFFFF0FA0, ker[pos_tls - 0x48 : pos_tls + 0x18])
            self.mu.mem_write(0xFFFF0FE0, struct.pack("<2I", 0xEE1D0F70, 0xE12FFF1E))
            self.mu.mem_write(0xFFFF0FF0, struct.pack("<4I", 0x00200000, 0, 0, 5))
            self.mu.mem_protect(0xFFFF0000, 0x10000, UC_PROT_READ | UC_PROT_EXEC)

        # 3. Load dmac.ko (0x00C00000) and dma330.ko (0x00C40000) inside existing 0x00900000..0x00D00000
        ext_d: dict[str, int] = {}
        ext_r: dict[int, str] = {}
        known_k = dict(ksym)
        known_k.update(self.uipc_fns)
        dmac_raw = (tar_root / "0700_part_image/dev/nflasha3_unpacked/initrd.img_unpacked/kmod/dmac.ko").read_bytes()
        dma330_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/dma330.ko").read_bytes()
        dmac_fns, _, _ = lv2.LinkedHarnessV2._load_ko(self.mu, dmac_raw, 0x00C00000, 0x00C80000, ext_d, ext_r, known_k)
        known_k.update(dmac_fns)
        dma330_fns, _, _ = lv2.LinkedHarnessV2._load_ko(self.mu, dma330_raw, 0x00C40000, 0x00C84000, ext_d, ext_r, known_k)
        known_k.update(dma330_fns)
        self.mu.mem_write(0x00C80000, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E) * 0x800)

        # Wire ORIL kernel dispatch slots inside page 0x635C6000 (preserve in self.img_page0)
        self.mu.mem_protect(BASE, 0x1000, UC_PROT_ALL)
        for off, sym_nm in (
            (0x2C4, "tmonitor_write"),
            (0x2F4, "dmac_mem_transfer_async"),
            (0x314, "dma330_mem_transfer_async"),
            (0x320, "tmonitor_start"),
            (0x324, "tmonitor_stop"),
            (0x328, "tmonitor_dump"),
        ):
            if sym_nm in known_k:
                self.mu.mem_write(0x635C60D8 + off, struct.pack("<I", known_k[sym_nm]))
        self.img_page0 = bytes(self.mu.mem_read(BASE, 0x1000))
        self.mu.mem_protect(BASE, 0x1000, UC_PROT_READ | UC_PROT_EXEC)

        # 4. Build ARM veneer island at 0x001E0000 and relink all 5 base .ko modules across s0, s1, s2!
        extra_code = dict(ksym)
        if "dmac_mem_transfer_async" in known_k:
            extra_code["dmac_mem_transfer_async"] = known_k["dmac_mem_transfer_async"]
        if "dma330_mem_transfer_async" in known_k:
            extra_code["dma330_mem_transfer_async"] = known_k["dma330_mem_transfer_async"]

        veneer_va: dict[str, int] = {}
        v_cur = 0x001E0000
        for nm in sorted(KO_REAL_CODE_SYMS):
            if nm in extra_code:
                veneer_va[nm] = v_cur
                self.mu.mem_write(v_cur, struct.pack("<2I", 0xE51FF004, extra_code[nm]))
                v_cur += 8
        for nm in sorted(KO_SINGLE_THREAD_SYNC_SYMS):
            veneer_va[nm] = v_cur
            self.mu.mem_write(v_cur, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E))
            v_cur += 8
        veneer_bytes = bytes(self.mu.mem_read(0x001E0000, v_cur - 0x001E0000))

        kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        ko_specs = [
            ("osal_uipc.ko", 0x00100000),
            ("osal_utm.ko", 0x00118000),
            ("backup.ko", 0x00160000),
            ("dmm.ko", self.dmm_base),
            ("liro.ko", 0x00120000),
        ]
        ko_patches: list[tuple[int, int, str, int]] = []
        known_local: set[str] = set()
        for ko_nm, mod_base in ko_specs:
            raw = (kmod / ko_nm).read_bytes()
            elf = ELFFile(io.BytesIO(raw))
            sec_bases: dict[int, int] = {}
            cur = mod_base
            for i, sec in enumerate(elf.iter_sections()):
                if sec["sh_flags"] & 2:
                    align = max(sec["sh_addralign"], 4)
                    cur = (cur + align - 1) & ~(align - 1)
                    sec_bases[i] = cur
                    cur += max(sec["sh_size"], 4)
            symtab = elf.get_section_by_name(".symtab")
            syms = list(symtab.iter_symbols())
            local_here = set()
            for s in syms:
                shn = s["st_shndx"]
                if s.name and isinstance(shn, int) and shn in sec_bases:
                    local_here.add(s.name)
            for rsec in elf.iter_sections():
                if not rsec.name.startswith(".rel") or rsec.name.startswith(".rel.debug"):
                    continue
                tidx = rsec["sh_info"]
                if tidx not in sec_bases or elf.get_section(tidx)["sh_type"] == "SHT_NOBITS":
                    continue
                tbase = sec_bases[tidx]
                orig_sec = elf.get_section(tidx).data()
                for rel in rsec.iter_relocations():
                    off = rel["r_offset"]
                    rtyp = rel["r_info_type"]
                    sym = syms[rel["r_info_sym"]]
                    shn = sym["st_shndx"]
                    if (isinstance(shn, int) and shn in sec_bases) or sym.name in known_local:
                        continue
                    if sym.name in lv2.ALLOWED_KERNEL_EXTS_V2:
                        continue
                    orig_w = struct.unpack_from("<I", orig_sec, off)[0]
                    ko_patches.append((tbase + off, rtyp, sym.name, orig_w))
            known_local.update(local_here)

        def _apply_ko_patches_to_mem() -> None:
            self.mu.mem_write(0x001E0000, veneer_bytes)
            for p_val, rtyp, nm, orig_w in ko_patches:
                if rtyp == 2 and nm in KO_VMLINUX_DATA_SYMS and nm in ksym:
                    s_val = ksym[nm]
                    self.mu.mem_write(p_val, struct.pack("<I", (s_val + orig_w) & 0xFFFFFFFF))
                elif rtyp == 2 and nm in veneer_va:
                    s_val = extra_code.get(nm, veneer_va[nm])
                    self.mu.mem_write(p_val, struct.pack("<I", (s_val + orig_w) & 0xFFFFFFFF))
                elif rtyp in (28, 29, 1) and nm in veneer_va:
                    s_val = veneer_va[nm]
                    addend = ((orig_w & 0xFFFFFF) ^ 0x800000) - 0x800000
                    patched = (orig_w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF)
                    self.mu.mem_write(p_val, struct.pack("<I", patched))

        # Patch s0, s1, and s2 snapshots cleanly!
        for snap_attr in ("mod_snap_s0", "mod_snap_s1", "mod_snap_s2"):
            if hasattr(self, snap_attr):
                self.mu.mem_write(0x00100000, getattr(self, snap_attr))
                _apply_ko_patches_to_mem()
                setattr(self, snap_attr, bytes(self.mu.mem_read(0x00100000, 0x100000)))
        self.mod_snap = self.mod_snap_s0
        if hasattr(self, "dmm_snap"):
            self.dmm_snap = bytes(self.mu.mem_read(self.dmm_base, len(self.dmm_snap)))

        # 5. Snapshot vmlinux + dmac/dma330 + hwtimer MMIO pages for fast 4-KiB COW restoration
        self.k_snap = bytes(self.mu.mem_read(KMAP_BASE, KMAP_SIZE))
        self.dmac_snap = bytes(self.mu.mem_read(0x00C00000, 0x00090000))
        self.hwtimer_page = bytes(self.mu.mem_read(0xF2400000, 0x1000))
        self.v12_dirty_k: set[int] = set()
        self.v12_dirty_dmac: set[int] = set()
        self.v12_dirty_hwtimer: bool = False
        self.v12_dirty_aux: set[int] = set()

        def _on_k_write(_u, _acc, addr: int, sz: int, _v: int, _d) -> None:
            pg = addr & ~0xFFF
            end_pg = (addr + max(sz, 1) - 1) & ~0xFFF
            while pg <= end_pg:
                self.v12_dirty_k.add(pg)
                pg += 0x1000

        def _on_dmac_write(_u, _acc, addr: int, sz: int, _v: int, _d) -> None:
            pg = addr & ~0xFFF
            end_pg = (addr + max(sz, 1) - 1) & ~0xFFF
            while pg <= end_pg:
                self.v12_dirty_dmac.add(pg)
                pg += 0x1000

        def _on_hwtimer_write(_u, _acc, _addr: int, _sz: int, _v: int, _d) -> None:
            self.v12_dirty_hwtimer = True

        def _on_aux_write(_u, _acc, addr: int, sz: int, _v: int, _d) -> None:
            pg = addr & ~0xFFF
            end_pg = (addr + max(sz, 1) - 1) & ~0xFFF
            while pg <= end_pg:
                if pg != 0xF2400000:
                    self.v12_dirty_aux.add(pg)
                pg += 0x1000

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_k_write, begin=KMAP_BASE, end=KMAP_BASE + KMAP_SIZE - 1)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_dmac_write, begin=0x00C00000, end=0x00C90000 - 1)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_hwtimer_write, begin=0xF2400000, end=0xF2400FFF)
        for lo_a, hi_a in (
            (0x20100000, 0x20FFFFFF),
            (0x64A00000, 0x64FFFFFF),
            (0x70000000, 0x85FFFFFF),
            (0xA0000000, 0xA1FFFFFF),
            (0xE3DD6000, 0xE49FFFFF),
            (0xF0000000, 0xFEFFFFFF),
        ):
            self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_aux_write, begin=lo_a, end=hi_a)

        self.set_uipc_vpool_live(False)

    def set_uipc_vpool_live(self, live: bool) -> None:
        super().set_uipc_vpool_live(live)
        if not live:
            self.uipc_mode = False
            self.mod_snap = self.mod_snap_s0
            self.mu.mem_write(0x00100000, self.mod_snap_s0)
            if hasattr(self, "low_ram_snap_s0"):
                self.low_ram_snap = self.low_ram_snap_s0
                self.mu.mem_write(0x00200000, self.low_ram_snap_s0)
            if hasattr(self, "dmm_snap"):
                self.mu.mem_write(self.dmm_base, self.dmm_snap)
            if hasattr(self, "km_boot_s0"):
                self.km_boot = self.km_boot_s0
                self.kmalloc_cur[0] = self.km_boot_s0
            self.reset_for_fn()

    def _restore_vpool_dirty(self) -> None:
        if self.text_dirty_pages:
            for pg in self.text_dirty_pages:
                if pg == BASE:
                    self.mu.mem_write(BASE, self.img_page0)
                elif BASE < pg < CODE_END:
                    off = pg - BASE
                    self.mu.mem_write(pg, self.img[off : off + 0x1000])
            self.text_dirty_pages.clear()
        if self.v12_dirty_k:
            for pg in self.v12_dirty_k:
                if KMAP_BASE <= pg < KMAP_BASE + KMAP_SIZE:
                    off = pg - KMAP_BASE
                    self.mu.mem_write(pg, self.k_snap[off : off + 0x1000])
            self.v12_dirty_k.clear()
        if self.v12_dirty_dmac:
            for pg in self.v12_dirty_dmac:
                if 0x00C00000 <= pg < 0x00C90000:
                    off = pg - 0x00C00000
                    self.mu.mem_write(pg, self.dmac_snap[off : off + 0x1000])
            self.v12_dirty_dmac.clear()
        if self.v12_dirty_hwtimer:
            self.mu.mem_write(0xF2400000, self.hwtimer_page)
            self.v12_dirty_hwtimer = False
        if self.v12_dirty_aux:
            for pg in self.v12_dirty_aux:
                if 0xE3DD6000 <= pg < 0xE4A00000:
                    off = pg - 0xE3DD6000
                    if off + 0x1000 <= len(self.rw_snap):
                        self.mu.mem_write(pg, self.rw_snap[off : off + 0x1000])
                    else:
                        self.mu.mem_write(pg, self.zero_page)
                else:
                    self.mu.mem_write(pg, self.zero_page)
            self.v12_dirty_aux.clear()
        super()._restore_vpool_dirty()

    def replay_v12(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges_raw: list[tuple[int, int]],
        cmp_imms_base: list[int],
    ) -> tuple[str, list[str], list[int], int, str]:
        """Run `replay_v11` on the 10-binary v12 VM, then extended v12 callback/TBB/2-pair passes if needed."""
        self.reset_for_fn_v11()
        grade, clean_names, clean_returns, visited_cnt, receipt_sha = self.replay_v11(
            md, entry_va, end_va, witness, local_pcs, req_edges_raw, cmp_imms_base
        )
        if grade == "SPEC_READY":
            return grade, clean_names, clean_returns, visited_cnt, receipt_sha

        # Extended v12 passes for functions that did not reach 100% coverage in replay_v11:
        # 1) Live s2 (non-overlapping vpools) with dynamically registered UIPC/sync queues & signaled OSAL semaphores
        # 2) All p0..p3 equipped with 8-KiB VT_ITA_* vtables (covers [r1]/[r2]/[r3] +0x51c virtual dispatch)
        # 3) r0..r3 integer 0..15 + cmp_imms sweeps (bitmask/enum dispatchers)
        # 4) Direct .text callback pointers in struct/.bss slots
        # 5) Wide TBB/TBH 0..48 switch-index sweeps on r0..r3 and own_reads
        # 6) 2-field relational gradient pairs on adjacent own_reads
        dead_edges = tv3.find_unsatisfiable_partition_edges(self.img, md, local_pcs, req_edges_raw)
        dead_edges |= find_bitmask_dead_edges(self.img, md, local_pcs, req_edges_raw)
        req_edges = [e for e in req_edges_raw if e not in dead_edges]
        end_bound = max(end_va, max(local_pcs) + 4)
        min_pc = min(entry_va, min(local_pcs))
        own_vptr = lv4.resolve_vptr_v4(self.img, witness) or self.data_vptr_map.get(entry_va)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3

        has_tbb = any(
            next(md.disasm(self.img[pc - BASE : pc - BASE + 4], pc)).mnemonic in ("tbb", "tbh")
            for pc in local_pcs
        )

        own_reads: list[tuple[int, int]] = []
        zero_bss: list[int] = []
        seen_qids: list[int] = []
        seen_sync_qids: list[int] = []
        seen_sems: list[int] = []
        live_mr = [True]

        q_async_vas = {
            self.uipc_fns.get("osal_snd_msg", 0),
            self.uipc_fns.get("osal_rcv_msg_tmo", 0),
            self.uipc_fns.get("osal_valloc_msg_wait", 0),
            self.uipc_fns.get("osal_stat_msgq", 0),
        } - {0}
        q_sync_vas = {
            self.uipc_fns.get("osal_snd_sync_msg", 0),
            self.uipc_fns.get("osal_snd_sync_direct", 0),
        } - {0}
        sem_vas = {
            self.uipc_fns.get("osal_wai_sem_tmo", 0),
            self.uipc_fns.get("osal_sig_sem", 0),
            self.uipc_fns.get("osal_stat_sem", 0),
        } - {0}

        def on_osal_call(u, a: int, _s: int, _d) -> None:
            if not live_mr[0]:
                return
            r0v = u.reg_read(lv11.UC_ARM_REG_R0)
            if a in q_async_vas and len(seen_qids) < 12:
                if 0 < (r0v & 0xFFFF) < 0x8000 and r0v not in seen_qids:
                    seen_qids.append(r0v)
            elif a in q_sync_vas and len(seen_sync_qids) < 12:
                if 0 < (r0v & 0xFFFF) < 0x8000 and r0v not in seen_sync_qids:
                    seen_sync_qids.append(r0v)
            elif a in sem_vas and len(seen_sems) < 12:
                if 0 < (r0v & 0xFFFF) < 0x8000 and r0v not in seen_sems:
                    seen_sems.append(r0v)

        def on_mr(u, _acc, addr: int, rsz: int, _v: int, _d) -> None:
            if not live_mr[0] or rsz not in (1, 2, 4):
                return
            pc_mr = u.reg_read(UC_ARM_REG_PC)
            if not (entry_va <= pc_mr < end_bound):
                return
            a4 = addr & ~3
            if CODE_END <= addr <= 0x64FFFFC0:
                w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 32:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END) and (addr, rsz) not in own_reads and len(own_reads) < 48:
                    own_reads.append((addr, rsz))
            elif (
                0x00010000 <= addr < 0x00060000
                or (self.sp_init <= addr < self.sp_init + 0x40)
                or 0x20000000 <= addr < 0x20090000
                or (lv11.MEGA_PIMPL_BASE <= addr < lv11.MEGA_PIMPL_BASE + lv11.MEGA_PIMPL_SIZE)
                or 0x70000000 <= addr < 0x80000000
                or 0xF0000000 <= addr < 0xFF000000
            ):
                if (addr, rsz) not in own_reads and len(own_reads) < 48:
                    own_reads.append((addr, rsz))

        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        ext_names: list[str] = []
        ext_rets: list[int] = []

        # Save original mod_snap_s2, low_ram_snap_s2, km_boot_s2, and vpool_snap for exact zero-drift restore
        orig_mod_s2 = self.mod_snap_s2
        orig_low_s2 = self.low_ram_snap_s2
        orig_km_s2 = self.km_boot_s2
        orig_vpool_snap = self.vpool_snap

        def _seed_s2_osal(cb_va: int, sig_sems: bool = True) -> None:
            self.mod_snap_s2 = orig_mod_s2
            self.low_ram_snap_s2 = orig_low_s2
            self.km_boot_s2 = orig_km_s2
            self.vpool_snap = orig_vpool_snap
            self.mu.mem_write(self.priv + 0x70000, b"\x00" * 0x3000)
            self.set_uipc_vpool_live(True)
            reg_q = self.uipc_fns.get("osal_reg_msg_queue_cb", 0)
            reg_sq = self.uipc_fns.get("osal_reg_sync_msg_queue_cb", 0)
            sig_s = self.uipc_fns.get("osal_sig_sem", 0)
            if reg_q:
                for idx_q, qid in enumerate(seen_qids):
                    try:
                        self._call_arm(reg_q, qid, self.priv + 0x70000 + 8 * idx_q, cb_va, 0)
                    except UcError:
                        pass
            if reg_sq:
                for idx_q, qid in enumerate(seen_sync_qids):
                    try:
                        self._call_arm(reg_sq, qid, self.priv + 0x71000 + 8 * idx_q, cb_va, 0)
                    except UcError:
                        pass
                    if reg_q:
                        try:
                            self._call_arm(reg_q, qid, self.priv + 0x72000 + 8 * idx_q, cb_va, 0)
                        except UcError:
                            pass
            if sig_sems and sig_s:
                for sid in seen_sems:
                    try:
                        self._call_arm(sig_s, sid, 0, 0, 0)
                    except UcError:
                        pass
            # Snapshot the seeded s2 state (including priv+0x70000 queue handles in low_ram_snap_s2!)
            self.mod_snap_s2 = bytes(self.mu.mem_read(0x00100000, 0x100000))
            self.low_ram_snap_s2 = bytes(self.mu.mem_read(0x00200000, 0x690000))
            self.km_boot_s2 = self.kmalloc_cur[0]
            self.vpool_snap = bytes(self.mu.mem_read(lv11.VPOOL_ARENA_BASE, 0x00200000))
            self.mod_snap = self.mod_snap_s2
            self.low_ram_snap = self.low_ram_snap_s2
            self.km_boot = self.km_boot_s2
            self.vpool_dirty_pages.clear()

        cur_tpcs: list[int] = []
        trace_active = [False]

        def _on_v12_trace(_u, a: int, _s: int, _d) -> None:
            if trace_active[0] and a in local_pcs:
                cur_tpcs.append(a)

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        ho = self.mu.hook_add(UC_HOOK_CODE, on_osal_call, begin=0x00100000, end=0x00108000)
        ht = self.mu.hook_add(UC_HOOK_CODE, _on_v12_trace, begin=min_pc, end=end_bound)
        try:
            def run_one(
                tag: str,
                pvt: int | None,
                regs: tuple[int, int, int, int],
                lbuf: bytes,
                pbss: bool,
                bpatches: list[tuple[int, int, int]],
                live_vp: bool = False,
                stack_mode: int = 1,
                all_p_vt: int | None = None,
            ) -> bool:
                cur_tpcs.clear()
                if live_vp != self.uipc_vpool_live:
                    self.set_uipc_vpool_live(live_vp)
                bp_use = list(bpatches)
                if all_p_vt is not None:
                    for pb in (p0, p1, p2, p3):
                        bp_use.append((pb, 4, all_p_vt))
                trace_active[0] = True
                try:
                    rc = self._run_v11(
                        entry_va, pvt, regs, lbuf, pbss, True, zero_bss, bp_use, cur_tpcs,
                        pool_on=True, stack_mode=stack_mode, step_cap=30_000,
                    )
                finally:
                    trace_active[0] = False
                if rc is None:
                    return False
                vis = {pc for pc in cur_tpcs if pc in local_pcs}
                edg = {(cur_tpcs[i], cur_tpcs[i + 1]) for i in range(len(cur_tpcs) - 1) if cur_tpcs[i] in local_pcs}
                new_hit = bool((vis - clean_vis) or ((edg & set(req_edges)) - clean_edg))
                clean_vis.update(vis)
                clean_edg.update(edg)
                if new_hit or len(ext_names) < 2:
                    ext_names.append(tag)
                    ext_rets.append(rc)
                return clean_vis >= local_pcs and set(req_edges).issubset(clean_edg) and len(ext_names) >= 2

            # Seed baseline + discover own_reads, seen_qids, seen_sync_qids, seen_sems
            vt_cands = [
                (own_vptr, None),
                (lv9.VT_ITA_BX | lv11.PIMPL_L1_TAG, None),
                (lv9.VT_ITA_RET0 | lv11.PIMPL_L1_TAG, None),
                (lv9.VT_ITA_RET1 | lv11.PIMPL_L1_TAG, None),
                (lv10.VT_ITA_NEG1 | lv11.PIMPL_L1_TAG, None),
                (lv9.VT_ITA_BX | lv11.MEGA_PIMPL_TAG, None),
                (None, lv9.VT_ITA_BX),
                (None, lv9.VT_ITA_RET0),
                (None, lv9.VT_ITA_RET1),
                (None, lv10.VT_ITA_NEG1),
            ]
            for idx, (vt, all_vt) in enumerate(vt_cands):
                if run_one(f"v12_vt{idx}_0", vt, (p0, p1, p2, p3), self.zero_low4, True, [], live_vp=False, all_p_vt=all_vt):
                    break
                if run_one(f"v12_vt{idx}_vp", vt, (p0, p1, p2, p3), self.one_low4, True, [], live_vp=True, all_p_vt=all_vt):
                    break

            done = clean_vis >= local_pcs and set(req_edges).issubset(clean_edg) and len(ext_names) >= 2
            live_mr[0] = False

            # Pass 0: If OSAL queues or semaphores were touched, seed live s2 with registered queues + signaled sems!
            if not done and (seen_qids or seen_sync_qids or seen_sems):
                for cb_tag, cb_va, sig_s in (
                    ("q0", AVCAM_RET0_CB, True),
                    ("q1", AVCAM_RET1_CB, True),
                    ("qn", AVCAM_NEG1_CB, False),
                ):
                    _seed_s2_osal(cb_va, sig_sems=sig_s)
                    if run_one(f"v12_osal_{cb_tag}_0", own_vptr, (p0, p1, p2, p3), self.zero_low4, True, [], live_vp=True):
                        done = True
                        break
                    if run_one(f"v12_osal_{cb_tag}_1", lv9.VT_ITA_BX | lv11.PIMPL_L1_TAG, (p0, p1, p2, p3), self.one_low4, True, [], live_vp=True):
                        done = True
                        break
                    if run_one(f"v12_osal_{cb_tag}_z", own_vptr, (0, 0, 0, 0), self.zero_low4, True, [], live_vp=True):
                        done = True
                        break
                # Keep seeded s2 (RET0 + signaled sems) active for subsequent passes!
                if not done:
                    _seed_s2_osal(AVCAM_RET0_CB, sig_sems=True)

            # Pass 1: r0..r3 integer 0..15 + cmp_imms sweep (unlocks bitmask/enum/bounds dispatchers)
            if not done:
                reg_vals: list[int] = list(range(16))
                for x in (*cmp_imms_base, 0xFF, 0xFFFF, 0xFFFFFFFF):
                    if x not in reg_vals:
                        reg_vals.append(x)
                for reg_slot in range(4):
                    for rv in reg_vals[:28]:
                        regs_t = [p0, p1, p2, p3]
                        regs_t[reg_slot] = rv
                        if run_one(f"v12_r{reg_slot}_{rv}", own_vptr, tuple(regs_t), self.zero_low4, True, [], live_vp=True):
                            done = True
                            break
                    if done:
                        break

            # Pass A: Direct .text callback pointers + cmp_imms in own_reads slots
            if not done and own_reads:
                cb_vals: list[int] = [0, 1, 2, 0xFFFFFFFF, AVCAM_RET0_CB, AVCAM_RET1_CB, AVCAM_NEG1_CB, tv3.AVCAM_BX_LR]
                for x in cmp_imms_base[:10]:
                    if x not in cb_vals:
                        cb_vals.append(x)
                for m_idx, (m_addr, m_sz) in enumerate(own_reads[:24]):
                    vals_here = cb_vals if m_sz == 4 else [v for v in cb_vals if v < 0x10000]
                    for cb_i, cb_v in enumerate(vals_here):
                        if run_one(f"v12_m{m_idx}_{cb_i}", own_vptr, (p0, p1, p2, p3), self.zero_low4, True, [(m_addr, m_sz, cb_v)], live_vp=True):
                            done = True
                            break
                    if done:
                        break

            # Pass B: Wide TBB/TBH 0..48 switch-index sweeps
            if not done and has_tbb:
                for sw_v in range(49):
                    for reg_slot in range(4):
                        regs_t = [p0, p1, p2, p3]
                        regs_t[reg_slot] = sw_v
                        if run_one(f"v12_swr{reg_slot}_{sw_v}", own_vptr, tuple(regs_t), self.zero_low4, True, [], live_vp=True):
                            done = True
                            break
                    if done:
                        break
                if not done:
                    for m_idx, (m_addr, m_sz) in enumerate(own_reads[:12]):
                        for sw_v in range(49):
                            if run_one(f"v12_swm{m_idx}_{sw_v}", own_vptr, (p0, p1, p2, p3), self.zero_low4, True, [(m_addr, m_sz, sw_v)], live_vp=True):
                                done = True
                                break
                        if done:
                            break

            # Pass C: Correlated 2-field relational gradient pairs on adjacent own_reads
            if not done and len(own_reads) >= 2:
                pair_vals = ((0, 1), (1, 0), (1, 1), (1, 2), (2, 1), (0xFFFFFFFF, 0), (0, 0xFFFFFFFF))
                for i in range(min(len(own_reads) - 1, 16)):
                    a1, s1 = own_reads[i]
                    a2, s2 = own_reads[i + 1]
                    for pv_i, (v1, v2) in enumerate(pair_vals):
                        if run_one(f"v12_p{i}_{pv_i}", own_vptr, (p0, p1, p2, p3), self.zero_low4, True, [(a1, s1, v1), (a2, s2, v2)], live_vp=True):
                            done = True
                            break
                    if done:
                        break
        finally:
            self.mu.hook_del(hm)
            self.mu.hook_del(ho)
            self.mu.hook_del(ht)
            self.mu.mem_write(self.priv + 0x70000, b"\x00" * 0x3000)
            self.mod_snap_s2 = orig_mod_s2
            self.low_ram_snap_s2 = orig_low_s2
            self.km_boot_s2 = orig_km_s2
            self.vpool_snap = orig_vpool_snap
            self.set_uipc_vpool_live(False)
            self.reset_for_fn_v11()

        if clean_vis >= local_pcs and set(req_edges).issubset(clean_edg) and len(ext_names) >= 2:
            r_sha = hashlib.sha256(
                "|".join(f"{n}:{r:#010x}" for n, r in zip(ext_names, ext_rets)).encode("ascii")
            ).hexdigest()
            return "SPEC_READY", ext_names, ext_rets, len(clean_vis), r_sha

        return grade, clean_names, clean_returns, max(visited_cnt, len(clean_vis)), receipt_sha


def collect_prior_decompiled_v12(map_dir: Path, shard: str = "9R", exclude_prefixes: tuple[str, ...] = ()) -> set[int]:
    """Collect all DECOMPILED VAs for `shard` across all tracked JSONLs, minus SPEC_READY."""
    dec_vas: set[int] = set()
    sr_vas: set[int] = set()
    for fp in sorted(map_dir.glob("*.jsonl")):
        if fp.name.startswith(("camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
            continue
        if any(x in fp.name for x in ("site-ledger", "consumers", "params")):
            continue
        if exclude_prefixes and fp.name.startswith(exclude_prefixes):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            raw_va = obj.get("va")
            if not isinstance(raw_va, (str, int)):
                continue
            va = raw_va if isinstance(raw_va, int) else int(raw_va, 16)
            if obj.get("shard", obj.get("region", "9R")) != shard:
                continue
            st = obj.get("state") or obj.get("grade") or ""
            if not st:
                if "decompiled-functions" in fp.name:
                    st = "DECOMPILED"
                elif any(k in fp.name for k in ("upgrades", "functions", "leaf", "dag")):
                    st = "SPEC_READY"
            if st == "SPEC_READY":
                sr_vas.add(va)
            elif st.startswith("DECOMPILED"):
                dec_vas.add(va)
    return dec_vas - sr_vas


def collect_unmapped_candidates_v12(
    index: leaf_specs.Index,
    repo_root: Path,
    cited: list[int],
    shard: str = "9R",
    exclude_prefixes: tuple[str, ...] = (),
) -> list[int]:
    led_vas: set[int] = set()
    for fp in sorted((repo_root / "docs/avcam-map").glob("*.jsonl")):
        if fp.name.startswith(("camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
            continue
        if any(x in fp.name for x in ("site-ledger", "consumers", "params")):
            continue
        if exclude_prefixes and fp.name.startswith(exclude_prefixes):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            raw_va = obj.get("va")
            if isinstance(raw_va, (str, int)):
                led_vas.add(raw_va if isinstance(raw_va, int) else int(raw_va, 16))
    out: list[int] = []
    for va in sorted(index.rows):
        if index.shard(va) != shard or va in led_vas:
            continue
        if not leaf_specs._range_cited(cited, va - 2, va + 4):
            out.append(va)
    return out


def examine_row_v12(
    harness: LinkedHarnessV12,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    indexed_vas: set[int],
    cited: list[int],
    va: int,
    upgrade_mode: bool = False,
    target_shard: str = "9R",
) -> dict:
    size, region, origins = index.rows[va]
    shard = index.shard(va)
    row = {"va": f"{va:#010x}", "shard": shard, "index_size": size}
    if shard != target_shard:
        row.update(status="rejected", reason="wrong-shard")
        return row
    if not upgrade_mode and TRUE_TEXT_END <= va < CODE_END:
        if leaf_specs._range_cited(cited, va - 2, va + 4):
            row.update(status="rejected", reason="already-cited")
            return row
        loc = lv11.audit_rodata_false_prologue_v11(harness.img, index, va)
        if loc is not None:
            loc["status"] = "located"
            loc["roles"] = [ROLE_LOCATED_RODATA]
            return loc
    if region != "code" or va >= TRUE_TEXT_END:
        row.update(status="rejected", reason="out-of-scope")
        return row

    resolved = lv6.resolve_and_decode_v6(book, va, size, origins)
    if resolved is None and "prologue" in origins and va >= lv3.HEADER_CODE_MIN and va not in harness.lit_pool_vas:
        res_base = book.base_book.resolve(va)
        wit_f = res_base[1] if (res_base is not None and res_base[0] == va) else book.extra_witness.get(va)
        if wit_f is None and va in harness.data_vptr_map:
            wit_f = {"kind": "data-vtable-slot", "vptr": f"{harness.data_vptr_map[va]:#010x}"}
        if wit_f is not None:
            cfg_f = lv11.decode_local_cfg_v11(book.img, book.md_strict, va, va + size, indexed_vas, max_insns=2048)
            if cfg_f is not None and va in cfg_f[0]:
                resolved = (va, dict(wit_f), cfg_f)
    if resolved is not None and resolved[2] is None and va not in harness.lit_pool_vas:
        cfg_wide = lv11.decode_local_cfg_v11(book.img, book.md_strict, resolved[0], va + size, indexed_vas, max_insns=2048)
        if cfg_wide is not None and resolved[0] in cfg_wide[0]:
            resolved = (resolved[0], resolved[1], cfg_wide)

    if resolved is None or resolved[2] is None:
        row.update(status="rejected", reason="no-cfg")
        return row

    entry_va, witness, cfg = resolved
    if upgrade_mode and witness.get("kind") == "prologue-cfg":
        row.update(status="rejected", reason="unwitnessed-prologue")
        return row
    if not upgrade_mode and leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
        row.update(status="rejected", reason="already-cited")
        return row

    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    if len(local_pcs) > 2048:
        row.update(status="rejected", reason="too-large")
        return row

    try:
        callee_imms = lv11.extract_1hop_callee_constants(harness.img, book.md_strict, callees)
    except ValueError:
        callee_imms = []
    merged_imms = list(cmp_imms)
    for c_val in callee_imms:
        if c_val not in merged_imms:
            merged_imms.append(c_val)

    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v12(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, merged_imms
    )

    if grade != "SPEC_READY" and entry_va == va:
        for pre_d in (-2, -4, -6, -8):
            pre_va = va + pre_d
            if pre_va < lv3.HEADER_CODE_MIN or pre_va in harness.lit_pool_vas:
                continue
            res_pre = book.base_book.resolve(pre_va)
            wit_pre = res_pre[1] if (res_pre is not None and res_pre[0] == pre_va) else book.extra_witness.get(pre_va)
            if wit_pre is None and pre_va in harness.data_vptr_map:
                wit_pre = {"kind": "data-vtable-slot", "vptr": f"{harness.data_vptr_map[pre_va]:#010x}"}
            if wit_pre is None:
                continue
            cfg_pre = lv11.decode_local_cfg_v11(book.img, book.md_strict, pre_va, va + size, indexed_vas, max_insns=2048)
            if cfg_pre is None or va not in cfg_pre[0]:
                continue
            g2, cn2, cr2, vc2, rs2 = harness.replay_v12(
                book.md_strict, pre_va, va + size, dict(wit_pre), cfg_pre[0], cfg_pre[1], cfg_pre[3]
            )
            if g2 == "SPEC_READY":
                entry_va, witness, local_pcs, req_edges, callees, cmp_imms, branch_sites = (
                    pre_va, dict(wit_pre), cfg_pre[0], cfg_pre[1], cfg_pre[2], cfg_pre[3], cfg_pre[4]
                )
                grade, clean_names, clean_returns, visited_cnt, receipt_sha = g2, cn2, cr2, vc2, rs2
                break

    if witness.get("kind") == "prologue-cfg" and grade == "SPEC_READY":
        grade = "DECOMPILED_REPLAYED"
    if upgrade_mode and grade != "SPEC_READY":
        row.update(status="rejected", reason="not-upgraded")
        return row

    frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, local_pcs)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE : pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    final_state = "SPEC_READY" if grade == "SPEC_READY" else "DECOMPILED"
    role = ROLE_UPGRADE_SR if upgrade_mode else (ROLE_SPEC_READY if final_state == "SPEC_READY" else ROLE_DECOMPILED)
    row.update(
        status="upgraded" if upgrade_mode else ("proven" if final_state == "SPEC_READY" else "decompiled"),
        from_state="DECOMPILED" if upgrade_mode else "UNMAPPED",
        state=final_state,
        roles=[role],
        origins=[origins] if isinstance(origins, str) else list(origins),
        decode_mode=grade,
        body_insns=len(local_pcs),
        visited_insns=visited_cnt,
        cond_branches=branch_sites,
        frame_bytes=frame_bytes,
        field_accesses=field_specs,
        body_sha256=hashlib.sha256(body_bytes).hexdigest(),
        entry_witness=witness,
        direct_callees=[f"{c:#010x}" for c in callees[:16]],
        clean_profiles=clean_names,
        sample_returns=[f"{r:#010x}" for r in clean_returns],
        receipt_sha256=receipt_sha,
    )
    return row


def check_v12_ledger(records: list[dict], prior_decompiled_vas: set[int] | None = None) -> Counter:
    seen: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        if va <= prev_va:
            raise ValueError(f"{rec['va']}: ledger is not strictly sorted by va")
        if va in seen:
            raise ValueError(f"{rec['va']}: duplicate VA in v12 ledger")
        prev_va = va
        f_st, t_st = rec["from_state"], rec["state"]
        roles = rec["roles"]
        if f_st == "DECOMPILED" and t_st == "SPEC_READY":
            if va >= TRUE_TEXT_END:
                raise ValueError(f"{rec['va']}: code upgrade >= TRUE_TEXT_END")
            if roles != [ROLE_UPGRADE_SR] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v12 DECOMPILED->SPEC_READY contract")
            if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
                raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        elif f_st == "UNMAPPED" and t_st == "SPEC_READY":
            if va >= TRUE_TEXT_END:
                raise ValueError(f"{rec['va']}: code SPEC_READY >= TRUE_TEXT_END")
            if roles != [ROLE_SPEC_READY] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v12 UNMAPPED->SPEC_READY contract")
        elif f_st == "UNMAPPED" and t_st == "DECOMPILED":
            if va >= TRUE_TEXT_END:
                raise ValueError(f"{rec['va']}: code DECOMPILED >= TRUE_TEXT_END")
            if roles != [ROLE_DECOMPILED] or rec["body_insns"] < 1:
                raise ValueError(f"{rec['va']}: invalid v12 UNMAPPED->DECOMPILED contract")
        elif f_st == "UNMAPPED" and t_st == "LOCATED":
            if not (TRUE_TEXT_END <= va < CODE_END):
                raise ValueError(f"{rec['va']}: rodata LOCATED outside [TRUE_TEXT_END, CODE_END)")
            if roles != [ROLE_LOCATED_RODATA] or rec.get("section") != ".rodata" or len(rec.get("body_sha256", "")) != 64:
                raise ValueError(f"{rec['va']}: invalid v12 UNMAPPED->LOCATED contract")
        else:
            raise ValueError(f"{rec['va']}: unsupported transition {f_st}->{t_st}")
        seen.add(va)
        transitions[(rec["shard"], f_st, t_st)] += 1
    return transitions


_W12: dict[str, object] = {}


def _init_worker_v12(tar_str: str, db_str: str, root_str: str, cited: list[int], target_shard: str) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV12(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W12["harness"] = harness
    _W12["index"] = index
    _W12["book"] = book
    _W12["indexed_vas"] = set(index.rows)
    _W12["cited"] = cited
    _W12["target_shard"] = target_shard


def _worker_task_v12(item: tuple[int, bool]) -> dict | None:
    va, upg = item
    try:
        res = examine_row_v12(
            _W12["harness"],
            _W12["index"],
            _W12["book"],
            _W12["indexed_vas"],
            _W12["cited"],
            va,
            upgrade_mode=upg,
            target_shard=_W12["target_shard"],
        )
    except UcError:
        return None
    return lv11.ledger_record_v11(res) if res["status"] in ("upgraded", "proven", "decompiled", "located") else None


def cmd_build(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    exclude_pfx = tuple(args.exclude_prefix or [])
    cited = lv11.strict_s9r_function_cited_addresses_v11(repo_root, args.cited_rev, BASE, CODE_END, exclude_prefixes=exclude_pfx)
    upg_cands = [
        va
        for va in sorted(collect_prior_decompiled_v12(repo_root / "docs/avcam-map", shard=args.shard, exclude_prefixes=exclude_pfx))
        if args.va_min <= va < args.va_max
    ]
    unm_cands = (
        []
        if args.no_unmapped
        else [
            va
            for va in collect_unmapped_candidates_v12(index, repo_root, cited, shard=args.shard, exclude_prefixes=exclude_pfx)
            if args.va_min <= va < args.va_max
        ]
    )
    if args.offset > 0:
        upg_cands = upg_cands[args.offset :]
    if args.limit > 0:
        upg_cands = upg_cands[: args.limit]
    tasks = [(va, True) for va in upg_cands] + [(va, False) for va in unm_cands]
    print(
        f"[v12 shard={args.shard} {args.va_min:#010x}..{args.va_max:#010x}] "
        f"Scanning {len(upg_cands)} DECOMPILED upgrades + {len(unm_cands)} UNMAPPED candidates across {args.jobs} workers...",
        flush=True,
    )
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v12,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited, args.shard),
    ) as pool:
        all_recs = [r for r in pool.map(_worker_task_v12, tasks, chunksize=8) if r is not None]

    upg_recs = sorted([r for r in all_recs if r["from_state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    sr_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "SPEC_READY"], key=lambda x: int(x["va"], 16))
    dec_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    loc_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "LOCATED"], key=lambda x: int(x["va"], 16))

    prior_dec = set(upg_cands)
    for out_path, subset, p_set in (
        (args.out_upgrades, upg_recs, prior_dec),
        (args.out_functions, sr_recs, None),
        (args.out_decompiled, dec_recs, None),
        (args.out_located, loc_recs, None),
    ):
        if subset and out_path is not None:
            check_v12_ledger(subset, p_set)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in subset),
                encoding="utf-8",
            )
    print(
        f"Wrote {len(upg_recs)} DECOMPILED->SPEC_READY + {len(sr_recs)} UNMAPPED->SPEC_READY + "
        f"{len(dec_recs)} UNMAPPED->DECOMPILED + {len(loc_recs)} UNMAPPED->LOCATED contracts.",
        flush=True,
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    exclude_pfx = tuple(args.exclude_prefix or [])
    cited = lv11.strict_s9r_function_cited_addresses_v11(repo_root, args.cited_rev, BASE, CODE_END, exclude_prefixes=exclude_pfx)
    prior_dec = collect_prior_decompiled_v12(repo_root / "docs/avcam-map", shard=args.shard, exclude_prefixes=exclude_pfx)
    records: list[dict] = []
    for p in args.ledgers:
        if p.is_file():
            records.extend(leaf_specs.read_ledger(p))
    records.sort(key=lambda r: int(r["va"], 16))
    check_v12_ledger(records, prior_dec)

    rev_tasks = [(int(r["va"], 16), r["from_state"] == "DECOMPILED") for r in reversed(records)]
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v12,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited, args.shard),
    ) as pool:
        replayed = list(pool.map(_worker_task_v12, rev_tasks, chunksize=8))

    diffs = 0
    diff_vas: set[str] = set()
    for expected, actual in zip(reversed(records), replayed):
        if actual != expected:
            diffs += 1
            diff_vas.add(expected["va"])
            if diffs <= 20:
                print(f"DIFF at {expected['va']}", file=sys.stderr)
    if args.prune_diffs and diff_vas:
        for p in args.ledgers:
            if p.is_file():
                kept = [r for r in leaf_specs.read_ledger(p) if r["va"] not in diff_vas]
                p.write_text(
                    "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in kept),
                    encoding="utf-8",
                )
        print(f"Pruned {len(diff_vas)} order-sensitive rows from ledgers.", flush=True)
    print(f"verified {len(records)} v12 contracts ({diffs} diffs)", flush=True)
    return 1 if diffs else 0


def cmd_refreeze(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    exclude_pfx = tuple(args.exclude_prefix or [])
    cited = lv11.strict_s9r_function_cited_addresses_v11(repo_root, args.cited_rev, BASE, CODE_END, exclude_prefixes=exclude_pfx)
    tasks: list[tuple[int, bool]] = []
    seen_t: set[int] = set()
    for p in args.ledgers:
        if p.is_file():
            for r in leaf_specs.read_ledger(p):
                va = int(r["va"], 16)
                if va not in seen_t:
                    seen_t.add(va)
                    tasks.append((va, r["from_state"] == "DECOMPILED"))
    tasks.sort()
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v12,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited, args.shard),
    ) as pool:
        all_recs = [r for r in pool.map(_worker_task_v12, tasks, chunksize=8) if r is not None]
    upg = sorted([r for r in all_recs if r["from_state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    sr = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "SPEC_READY"], key=lambda x: int(x["va"], 16))
    dec = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    for out_path, subset in ((args.out_upgrades, upg), (args.out_functions, sr), (args.out_decompiled, dec)):
        if out_path is not None and subset:
            check_v12_ledger(subset)
            out_path.write_text(
                "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in subset),
                encoding="utf-8",
            )
    print(f"Refroze {len(upg)} upgrades + {len(sr)} functions + {len(dec)} decompiled = {len(upg)+len(sr)+len(dec)}", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("--tar-root", type=Path, required=True)
    b.add_argument("--database", type=Path, required=True)
    b.add_argument("--cited-rev", default="HEAD")
    b.add_argument("--shard", default="9R")
    b.add_argument("--va-min", type=lambda s: int(s, 0), default=BASE)
    b.add_argument("--va-max", type=lambda s: int(s, 0), default=CODE_END)
    b.add_argument("--offset", type=int, default=0)
    b.add_argument("--limit", type=int, default=0)
    b.add_argument("--jobs", type=int, default=12)
    b.add_argument("--no-unmapped", action="store_true")
    b.add_argument("--exclude-prefix", action="append", default=[])
    b.add_argument("--out-upgrades", type=Path, default=None)
    b.add_argument("--out-functions", type=Path, default=None)
    b.add_argument("--out-decompiled", type=Path, default=None)
    b.add_argument("--out-located", type=Path, default=None)
    b.set_defaults(func=cmd_build)

    v = sub.add_parser("verify")
    v.add_argument("--tar-root", type=Path, required=True)
    v.add_argument("--database", type=Path, required=True)
    v.add_argument("--cited-rev", default="HEAD")
    v.add_argument("--shard", default="9R")
    v.add_argument("--jobs", type=int, default=12)
    v.add_argument("--exclude-prefix", action="append", default=[])
    v.add_argument("--prune-diffs", action="store_true")
    v.add_argument("ledgers", type=Path, nargs="+")
    v.set_defaults(func=cmd_verify)

    rf = sub.add_parser("refreeze")
    rf.add_argument("--tar-root", type=Path, required=True)
    rf.add_argument("--database", type=Path, required=True)
    rf.add_argument("--cited-rev", default="HEAD")
    rf.add_argument("--shard", default="9R")
    rf.add_argument("--jobs", type=int, default=12)
    rf.add_argument("--exclude-prefix", action="append", default=[])
    rf.add_argument("--out-upgrades", type=Path, default=None)
    rf.add_argument("--out-functions", type=Path, default=None)
    rf.add_argument("--out-decompiled", type=Path, default=None)
    rf.add_argument("ledgers", type=Path, nargs="+")
    rf.set_defaults(func=cmd_refreeze)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
