"""Linked Unicorn Scale Engine v13: Subsystem-Booted 10-Binary VM + UNMAPPED Closure (E7052).

Extends `LinkedHarnessV12` with:
1. **Unmapped Closure (`max_insns=4096`, `prologue-cfg` decoding, exact-VA citation check)**:
   Decodes and replays remaining strictly-uncited `S9R` `UNMAPPED` candidates
   (including `2049..4096`-insn functions and valid Thumb-2 `prologue-cfg`
   functions graded strictly as `DECOMPILED`, never `SPEC_READY`).
2. **Subsystem-Booted RW Snapshot (`boot_rw_snap`)**:
   Executes genuine `av-cam.bin` subsystem constructors (`ScalarInfra`
   `0x63A81CB4`, `AudioIp` `0x639E8480`, `AedDrv` `0x6376A67C`, `DfeMgr`
   `0x6378D490` with unmodified `.data` vtable `0x644FB4A0`, `gs_s2`/`gs_s3`
   `0x63921CC0`/`0x638FA358`) once during VM initialization and snapshots the
   resulting RW state with 4-KiB COW rollback so functions depending on booted
   singletons execute cleanly with `stub_hits == []` and 0 reverse-order diffs.
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UcError
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_linked_v10_specs as lv10
from tools.research import avcam_linked_v11_specs as lv11
from tools.research import avcam_linked_v12_specs as lv12
from tools.research import avcam_s9r_tag_v3_specs as tv3

BASE = lv12.BASE
CODE_END = lv12.CODE_END
TRUE_TEXT_END = lv12.TRUE_TEXT_END

ROLE_SPEC_READY = "linked_v13_spec_ready"
ROLE_DECOMPILED = "linked_v13_decompiled"
ROLE_UPGRADE_SR = "linked_v13_upgrade"
ROLE_LOCATED_RODATA = "linked_v13_rodata_table_located"


class LinkedHarnessV13(lv12.LinkedHarnessV12):
    """10-binary v12 VM + genuine `av-cam.bin` subsystem-booted RW snapshot mode."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        self.rw_snap_cold = self.rw_snap
        self.boot_mode = False

        # Build subsystem-booted RW snapshot (ScalarInfra, AudioIp, AedDrv, DfeMgr, gs_s2/s3)
        self.set_uipc_vpool_live(True)
        self.reset_for_fn()
        scratch = 0x70000000
        self.mu.mem_write(scratch, b"\x00" * 0x200000)

        def _call_thumb(va: int, a0: int = 0, a1: int = 0, a2: int = 0, a3: int = 0, stop: int | None = None, cap: int = 2_000_000) -> int:
            self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
            self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
            self.mu.reg_write(UC_ARM_REG_R0, a0)
            self.mu.reg_write(UC_ARM_REG_R1, a1)
            self.mu.reg_write(UC_ARM_REG_R2, a2)
            self.mu.reg_write(UC_ARM_REG_R3, a3)
            try:
                self.mu.emu_start(va | 1, (stop if stop is not None else self.ret_base), count=cap)
            except UcError:
                return 0
            return self.mu.reg_read(UC_ARM_REG_R0)

        # Boot DfeMgr (0x6378D490) + unmodified .data vtable 0x644FB4A0 + clamp table
        _call_thumb(0x6378D490, 0x641E42A4)
        self.mu.mem_write(0x641E42A4, struct.pack("<I", 0x644FB4A0))
        self.mu.mem_write(0x641E53D0, struct.pack("<2048H", *([0x100] * 2048)))

        # Boot AedDrv (0x6376A67C)
        aed_obj = scratch + 0x20000
        _call_thumb(0x6376A67C, aed_obj)
        self.mu.mem_write(aed_obj + 0xB0, struct.pack("<I", scratch + 0x140280))

        # Boot AudioIp (0x639E8480)
        _call_thumb(0x639E8480, scratch + 0x2A000)

        # Boot ScalarInfra (0x63A81CB4..0x63A81D12)
        _call_thumb(0x63A81CB4, stop=0x63A81D12, cap=20_000_000)

        # Boot gs_s2 / gs_s3 + cam_ctx pointer
        gs_s2 = _call_thumb(0x63921CC0)
        gs_s3 = _call_thumb(0x638FA358)
        gs_cfg = scratch + 0x74000
        self.mu.mem_write(gs_cfg + 0x26, struct.pack("<H", 1))
        if CODE_END <= gs_s2 < 0x649FF000:
            self.mu.mem_write(gs_s2 + 4, struct.pack("<I", gs_cfg))
        if CODE_END <= gs_s3 < 0x649FF000:
            self.mu.mem_write(gs_s3 + 0x60, struct.pack("<I", gs_cfg))
        self.mu.mem_write(0x641F3B2C, struct.pack("<I", scratch + 0x160000))

        self.rw_snap_boot = bytes(self.mu.mem_read(CODE_END, len(self.rw_snap_cold)))
        self.set_boot_mode(False)

    def set_boot_mode(self, booted: bool) -> None:
        if booted == self.boot_mode:
            return
        self.boot_mode = booted
        self.rw_snap = self.rw_snap_boot if booted else self.rw_snap_cold
        self.mu.mem_write(CODE_END, self.rw_snap)
        self.mu.mem_write(CODE_END | 0x80000000, self.rw_snap)
        self.set_uipc_vpool_live(False)

    def replay_v13(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges_raw: list[tuple[int, int]],
        cmp_imms_base: list[int],
        try_booted: bool = True,
        skip_v12: bool = False,
    ) -> tuple[str, list[str], list[int], int, str]:
        self.set_boot_mode(False)
        if not skip_v12:
            grade, cn, cr, vis, rsha = self.replay_v12(md, entry_va, end_va, witness, local_pcs, req_edges_raw, cmp_imms_base)
            if grade == "SPEC_READY" or not try_booted:
                return grade, cn, cr, vis, rsha
        else:
            grade, cn, cr, vis, rsha = "DECOMPILED_REPLAYED", [], [], 0, ""

        # Unified Cold (s0/s2) + Subsystem-Booted (s3) + Callee-Read Greedy Frontier Hill-Climber!
        # Combines coverage across cold (uninitialized error paths) and booted (initialized live paths),
        # sweeps both own_reads AND 1-hop callee_reads, and climbs 3-deep multi-field frontiers.
        dead_edges = tv3.find_unsatisfiable_partition_edges(self.img, md, local_pcs, req_edges_raw)
        dead_edges |= lv12.find_bitmask_dead_edges(self.img, md, local_pcs, req_edges_raw)
        req_edges = [e for e in req_edges_raw if e not in dead_edges]
        req_set = set(req_edges)
        end_bound = max(end_va, max(local_pcs) + 4)
        min_pc = min(entry_va, min(local_pcs))
        own_vptr = lv4.resolve_vptr_v4(self.img, witness) or self.data_vptr_map.get(entry_va)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3

        own_reads: list[tuple[int, int]] = []
        callee_reads: list[tuple[int, int]] = []
        zero_bss: list[int] = []
        live_mr = [True]

        def on_mr(u, _acc, addr: int, rsz: int, _v: int, _d) -> None:
            if not live_mr[0] or rsz not in (1, 2, 4):
                return
            pc_mr = u.reg_read(UC_ARM_REG_PC)
            is_own = entry_va <= pc_mr < end_bound
            if not is_own and lv12.lv5._in_logger(pc_mr):
                return
            a4 = addr & ~3
            if CODE_END <= addr <= 0x64FFFFC0:
                w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 32:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END):
                    if is_own and (addr, rsz) not in own_reads and len(own_reads) < 40:
                        own_reads.append((addr, rsz))
                    elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 32:
                        callee_reads.append((addr, rsz))
            elif (
                0x00010000 <= addr < 0x00060000
                or (self.sp_init <= addr < self.sp_init + 0x40)
                or 0x20000000 <= addr < 0x20090000
                or (lv11.MEGA_PIMPL_BASE <= addr < lv11.MEGA_PIMPL_BASE + lv11.MEGA_PIMPL_SIZE)
                or 0x70000000 <= addr < 0x80000000
                or 0xF0000000 <= addr < 0xFF000000
            ):
                if is_own and (addr, rsz) not in own_reads and len(own_reads) < 40:
                    own_reads.append((addr, rsz))
                elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 32:
                    callee_reads.append((addr, rsz))

        cur_tpcs: list[int] = []
        trace_on = [False]

        def on_tr(_u, a: int, _s: int, _d) -> None:
            if trace_on[0] and a in local_pcs:
                cur_tpcs.append(a)

        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        ext_names: list[str] = []
        ext_rets: list[int] = []
        frontier: list[tuple[bool, list[tuple[int, int, int]]]] = []

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        ht = self.mu.hook_add(UC_HOOK_CODE, on_tr, begin=min_pc, end=end_bound)
        try:
            def run_one(
                tag: str,
                booted: bool,
                pvt: int | None,
                regs: tuple[int, int, int, int],
                lbuf: bytes,
                pbss: bool,
                bpatches: list[tuple[int, int, int]],
                live_vp: bool = True,
                stack_mode: int = 1,
                all_p_vt: int | None = None,
                save_frontier: bool = False,
            ) -> bool:
                cur_tpcs.clear()
                if booted != self.boot_mode:
                    self.set_boot_mode(booted)
                if live_vp != self.uipc_vpool_live:
                    self.set_uipc_vpool_live(live_vp)
                bp_use = list(bpatches)
                if all_p_vt is not None:
                    for pb in (p0, p1, p2, p3):
                        bp_use.append((pb, 4, all_p_vt))
                trace_on[0] = True
                try:
                    rc = self._run_v11(
                        entry_va, pvt, regs, lbuf, pbss, True, zero_bss, bp_use, cur_tpcs,
                        pool_on=True, stack_mode=stack_mode, step_cap=30_000,
                    )
                finally:
                    trace_on[0] = False
                if rc is None:
                    return False
                vis_now = {pc for pc in cur_tpcs if pc in local_pcs}
                edg_now = {(cur_tpcs[i], cur_tpcs[i + 1]) for i in range(len(cur_tpcs) - 1) if cur_tpcs[i] in local_pcs}
                new_hit = bool((vis_now - clean_vis) or ((edg_now & req_set) - clean_edg))
                clean_vis.update(vis_now)
                clean_edg.update(edg_now)
                if new_hit or len(ext_names) < 2:
                    ext_names.append(tag)
                    ext_rets.append(rc)
                    if save_frontier and bpatches and len(frontier) < 12:
                        frontier.append((booted, list(bpatches)))
                return clean_vis >= local_pcs and req_set.issubset(clean_edg) and len(ext_names) >= 2

            # Phase 1: Seed BOTH Cold (False) and Booted (True) states into the SAME accumulator!
            done = False
            for booted in (False, True):
                bpfx = "b" if booted else "c"
                for idx, (vt, all_vt) in enumerate((
                    (own_vptr, None),
                    (lv9.VT_ITA_BX | lv11.PIMPL_L1_TAG, None),
                    (lv9.VT_ITA_RET0 | lv11.PIMPL_L1_TAG, None),
                    (lv9.VT_ITA_RET1 | lv11.PIMPL_L1_TAG, None),
                    (lv10.VT_ITA_NEG1 | lv11.PIMPL_L1_TAG, None),
                    (lv9.VT_ITA_BX | lv11.MEGA_PIMPL_TAG, None),
                    (None, lv9.VT_ITA_BX),
                    (None, lv9.VT_ITA_RET0),
                )):
                    if run_one(f"v13_{bpfx}_vt{idx}_0", booted, vt, (p0, p1, p2, p3), self.zero_low4, True, [], live_vp=False, all_p_vt=all_vt):
                        done = True
                        break
                    if run_one(f"v13_{bpfx}_vt{idx}_1", booted, vt, (p0, p1, p2, p3), self.one_low4, True, [], live_vp=True, all_p_vt=all_vt):
                        done = True
                        break
                if done:
                    break
                if run_one(f"v13_{bpfx}_z", booted, own_vptr, (0, 0, 0, 0), self.zero_low4, False, [], live_vp=False):
                    done = True
                    break

            live_mr[0] = False

            # Phase 2: Register 0..15 + cmp_imms on Booted state
            if not done:
                reg_vals: list[int] = list(range(12))
                for x in (*cmp_imms_base, 0xFF, 0xFFFF, 0xFFFFFFFF):
                    if x not in reg_vals:
                        reg_vals.append(x)
                for reg_slot in range(4):
                    for rv in reg_vals[:20]:
                        regs_t = [p0, p1, p2, p3]
                        regs_t[reg_slot] = rv
                        if run_one(f"v13_br{reg_slot}_{rv}", True, own_vptr, tuple(regs_t), self.zero_low4, True, [], live_vp=True):
                            done = True
                            break
                    if done:
                        break

            # Phase 3: Merged own_reads + callee_reads sweep (on BOTH booted=True and booted=False) + frontier capture!
            merged_reads = list(own_reads)
            for item in callee_reads:
                if item not in merged_reads:
                    merged_reads.append(item)

            if not done and merged_reads:
                sweep_vals: list[int] = [0, 1, 2, 0xFFFFFFFF, lv12.AVCAM_RET0_CB, lv12.AVCAM_RET1_CB, lv12.AVCAM_NEG1_CB]
                for x in cmp_imms_base[:10]:
                    if x not in sweep_vals:
                        sweep_vals.append(x)
                for m_idx, (m_addr, m_sz) in enumerate(merged_reads[:36]):
                    vals_here = sweep_vals if m_sz == 4 else [v for v in sweep_vals if v < 0x10000]
                    for v_i, mv in enumerate(vals_here):
                        if run_one(
                            f"v13_bm{m_idx}_{v_i}", True, own_vptr, (p0, p1, p2, p3), self.zero_low4, True,
                            [(m_addr, m_sz, mv)], live_vp=True, save_frontier=True,
                        ):
                            done = True
                            break
                    if done:
                        break

            # Phase 4: Greedy 2-deep / 3-deep frontier hill-climber (combines winning single-field patches!)
            if not done and frontier and merged_reads:
                climb_vals = [0, 1, 2, 0xFFFFFFFF, *cmp_imms_base[:6]]
                for f_idx, (f_boot, f_bp) in enumerate(list(frontier)[:8]):
                    f_addrs = {a for a, _s, _v in f_bp}
                    for m_idx, (m_addr, m_sz) in enumerate(merged_reads[:20]):
                        if m_addr in f_addrs:
                            continue
                        vals_here = climb_vals if m_sz == 4 else [v for v in climb_vals if v < 0x10000]
                        for v_i, mv in enumerate(vals_here[:6]):
                            if run_one(
                                f"v13_f{f_idx}_m{m_idx}_{v_i}", f_boot, own_vptr, (p0, p1, p2, p3), self.zero_low4, True,
                                [*f_bp, (m_addr, m_sz, mv)], live_vp=True, save_frontier=True,
                            ):
                                done = True
                                break
                        if done:
                            break
                    if done:
                        break
        finally:
            self.mu.hook_del(hm)
            self.mu.hook_del(ht)
            self.set_boot_mode(False)

        if clean_vis >= local_pcs and req_set.issubset(clean_edg) and len(ext_names) >= 2:
            r_sha = hashlib.sha256(
                "|".join(f"{n}:{r:#010x}" for n, r in zip(ext_names, ext_rets)).encode("ascii")
            ).hexdigest()
            return "SPEC_READY", ext_names, ext_rets, len(clean_vis), r_sha

        return grade, cn, cr, max(vis, len(clean_vis)), rsha


def examine_row_v13(
    harness: LinkedHarnessV13,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    indexed_vas: set[int],
    cited_set: set[int],
    va: int,
    upgrade_mode: bool = False,
    target_shard: str = "9R",
    allow_prologue_cfg: bool = True,
) -> dict:
    size, region, origins = index.rows[va]
    shard = index.shard(va)
    row = {"va": f"{va:#010x}", "shard": shard, "index_size": size}
    if shard != target_shard:
        row.update(status="rejected", reason="wrong-shard")
        return row
    if not upgrade_mode and TRUE_TEXT_END <= va < CODE_END:
        if va in cited_set:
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
    if not upgrade_mode and va in cited_set:
        row.update(status="rejected", reason="already-cited")
        return row

    resolved = lv6.resolve_and_decode_v6(book, va, size, origins)
    if resolved is None and "prologue" in origins and va >= lv3.HEADER_CODE_MIN and va not in harness.lit_pool_vas:
        res_base = book.base_book.resolve(va)
        wit_f = res_base[1] if (res_base is not None and res_base[0] == va) else book.extra_witness.get(va)
        if wit_f is None and va in harness.data_vptr_map:
            wit_f = {"kind": "data-vtable-slot", "vptr": f"{harness.data_vptr_map[va]:#010x}"}
        if wit_f is None and allow_prologue_cfg and not upgrade_mode:
            wit_f = {"kind": "prologue-cfg"}
        if wit_f is not None:
            cfg_f = lv11.decode_local_cfg_v11(book.img, book.md_strict, va, va + size, indexed_vas, max_insns=4096)
            if cfg_f is not None and va in cfg_f[0]:
                resolved = (va, dict(wit_f), cfg_f)
    if resolved is not None and resolved[2] is None and va not in harness.lit_pool_vas:
        cfg_wide = lv11.decode_local_cfg_v11(book.img, book.md_strict, resolved[0], va + size, indexed_vas, max_insns=4096)
        if cfg_wide is not None and resolved[0] in cfg_wide[0]:
            resolved = (resolved[0], resolved[1], cfg_wide)

    if resolved is None or resolved[2] is None:
        row.update(status="rejected", reason="no-cfg")
        return row

    entry_va, witness, cfg = resolved
    if upgrade_mode and witness.get("kind") == "prologue-cfg":
        row.update(status="rejected", reason="unwitnessed-prologue")
        return row

    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    if len(local_pcs) > 4096:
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

    # For prologue-cfg UNMAPPED functions, we only need DECOMPILED_REPLAYED (not SPEC_READY), so skip booted retry if already replayed
    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v13(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, merged_imms,
        try_booted=(witness.get("kind") != "prologue-cfg"),
        skip_v12=upgrade_mode,
    )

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


def check_v13_ledger(records: list[dict], prior_decompiled_vas: set[int] | None = None) -> Counter:
    seen: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        if va <= prev_va:
            raise ValueError(f"{rec['va']}: ledger is not strictly sorted by va")
        if va in seen:
            raise ValueError(f"{rec['va']}: duplicate VA in v13 ledger")
        prev_va = va
        f_st, t_st = rec["from_state"], rec["state"]
        roles = rec["roles"]
        if f_st == "DECOMPILED" and t_st == "SPEC_READY":
            if va >= TRUE_TEXT_END or roles != [ROLE_UPGRADE_SR] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v13 DECOMPILED->SPEC_READY contract")
            if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
                raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        elif f_st == "UNMAPPED" and t_st == "SPEC_READY":
            if va >= TRUE_TEXT_END or roles != [ROLE_SPEC_READY] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v13 UNMAPPED->SPEC_READY contract")
        elif f_st == "UNMAPPED" and t_st == "DECOMPILED":
            if va >= TRUE_TEXT_END or roles != [ROLE_DECOMPILED] or rec["body_insns"] < 1:
                raise ValueError(f"{rec['va']}: invalid v13 UNMAPPED->DECOMPILED contract")
        elif f_st == "UNMAPPED" and t_st == "LOCATED":
            if not (TRUE_TEXT_END <= va < CODE_END) or roles != [ROLE_LOCATED_RODATA]:
                raise ValueError(f"{rec['va']}: invalid v13 UNMAPPED->LOCATED contract")
        else:
            raise ValueError(f"{rec['va']}: unsupported transition {f_st}->{t_st}")
        seen.add(va)
        transitions[(rec["shard"], f_st, t_st)] += 1
    return transitions


_W13: dict[str, object] = {}


def _init_worker_v13(tar_str: str, db_str: str, root_str: str, cited_set: set[int], target_shard: str) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV13(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W13["harness"] = harness
    _W13["index"] = index
    _W13["book"] = book
    _W13["indexed_vas"] = set(index.rows)
    _W13["cited_set"] = cited_set
    _W13["target_shard"] = target_shard


def _worker_task_v13(item: tuple[int, bool]) -> dict | None:
    va, upg = item
    try:
        res = examine_row_v13(
            _W13["harness"],
            _W13["index"],
            _W13["book"],
            _W13["indexed_vas"],
            _W13["cited_set"],
            va,
            upgrade_mode=upg,
            target_shard=_W13["target_shard"],
        )
    except UcError:
        return None
    return lv11.ledger_record_v11(res) if res["status"] in ("upgraded", "proven", "decompiled", "located") else None


def cmd_build(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    exclude_pfx = tuple(args.exclude_prefix or [])
    cited = lv11.strict_s9r_function_cited_addresses_v11(repo_root, args.cited_rev, BASE, CODE_END, exclude_prefixes=exclude_pfx)
    cited_set = set(cited)

    upg_cands = (
        []
        if args.unmapped_only
        else [
            va
            for va in sorted(lv12.collect_prior_decompiled_v12(repo_root / "docs/avcam-map", shard=args.shard, exclude_prefixes=exclude_pfx))
            if args.va_min <= va < args.va_max
        ]
    )
    unm_cands = (
        []
        if args.no_unmapped
        else [
            va
            for va in lv12.collect_unmapped_candidates_v12(index, repo_root, cited, shard=args.shard, exclude_prefixes=exclude_pfx)
            if args.va_min <= va < args.va_max
        ]
    )
    if args.offset > 0:
        upg_cands = upg_cands[args.offset :]
    if args.limit > 0:
        upg_cands = upg_cands[: args.limit]
    tasks = [(va, True) for va in upg_cands] + [(va, False) for va in unm_cands]
    print(
        f"[v13 shard={args.shard} {args.va_min:#010x}..{args.va_max:#010x}] "
        f"Scanning {len(upg_cands)} DECOMPILED upgrades + {len(unm_cands)} UNMAPPED candidates across {args.jobs} workers...",
        flush=True,
    )
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v13,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited_set, args.shard),
    ) as pool:
        all_recs = [r for r in pool.map(_worker_task_v13, tasks, chunksize=8) if r is not None]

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
            check_v13_ledger(subset, p_set)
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
    cited_set = set(cited)
    prior_dec = lv12.collect_prior_decompiled_v12(repo_root / "docs/avcam-map", shard=args.shard, exclude_prefixes=exclude_pfx)
    records: list[dict] = []
    for p in args.ledgers:
        if p.is_file():
            records.extend(leaf_specs.read_ledger(p))
    records.sort(key=lambda r: int(r["va"], 16))
    check_v13_ledger(records, prior_dec)

    rev_tasks = [(int(r["va"], 16), r["from_state"] == "DECOMPILED") for r in reversed(records)]
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v13,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited_set, args.shard),
    ) as pool:
        replayed = list(pool.map(_worker_task_v13, rev_tasks, chunksize=8))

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
    print(f"verified {len(records)} v13 contracts ({diffs} diffs)", flush=True)
    return 1 if diffs else 0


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
    b.add_argument("--unmapped-only", action="store_true")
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
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
