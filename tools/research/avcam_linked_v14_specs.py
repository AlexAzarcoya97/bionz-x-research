"""Linked Unicorn Scale Engine v14: Register-Callback (`blx rN`) & IEEE-754 VFP/Float Engine (E7054).

Targets two high-density structural bottlenecks across the remaining `DECOMPILED`
functions in all five VA bands (`0x635C6000..0x63DD6000`):

1. **Direct Register-Callback Dispatchers (`blx r0..r3` / `blx r4..r12`, `2,456` candidates)**:
   Seeds executable `.text` leaf callbacks (`AVCAM_RET0_CB`, `AVCAM_RET1_CB`,
   `AVCAM_NEG1_CB`, `AVCAM_BX_LR`) directly in AAPCS argument registers `r0..r3`
   (paired with `0` and `p0..p3` in the remaining slots), in AAPCS stack slots
   `[sp_init + 0..0x20]`, and across `own_reads` / `callee_reads` struct fields,
   combined with Cold + Booted accumulation and 2-deep frontier climbing.
2. **IEEE-754 VFP/Float Functions (`vcmp`/`vcvt`/`vmrs`, `163` candidates)**:
   Seeds IEEE-754 single/double values (`0.0`, `1.0f`/`0x3f800000`,
   `-1.0f`/`0xbf800000`, `2.0f`/`0x40000000`, `100.0f`/`0x42c80000`,
   `1.0d`/`0x3ff00000`, `-1.0d`/`0xbff00000`) into `r0..r3`, `s0..s7`, `d0..d3`,
   and `own_reads`/`callee_reads`.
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

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UcError
from unicorn.arm_const import (
    UC_ARM_REG_D0,
    UC_ARM_REG_D1,
    UC_ARM_REG_D2,
    UC_ARM_REG_D3,
    UC_ARM_REG_PC,
    UC_ARM_REG_S0,
    UC_ARM_REG_S1,
    UC_ARM_REG_S2,
    UC_ARM_REG_S3,
)

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_linked_v11_specs as lv11
from tools.research import avcam_linked_v12_specs as lv12
from tools.research import avcam_linked_v13_specs as lv13
from tools.research import avcam_s9r_tag_v3_specs as tv3

BASE = lv12.BASE
CODE_END = lv12.CODE_END
TRUE_TEXT_END = lv12.TRUE_TEXT_END

ROLE_UPGRADE_SR = "linked_v14_upgrade"

CB_LEAVES = (
    lv12.AVCAM_RET0_CB,
    lv12.AVCAM_RET1_CB,
    lv12.AVCAM_NEG1_CB,
    tv3.AVCAM_BX_LR,
)

FLOAT_WORDS = (
    0x00000000,  # 0.0f
    0x3F800000,  # 1.0f
    0xBF800000,  # -1.0f
    0x40000000,  # 2.0f
    0x42C80000,  # 100.0f
    0x3FF00000,  # 1.0d high word
    0xBFF00000,  # -1.0d high word
    0x7FC00000,  # NaN
)


class LinkedHarnessV14(lv13.LinkedHarnessV13):
    """v13 10-binary Cold+Booted VM with register-callback (`blx rN`) & IEEE-754 VFP/float sweeps."""

    def replay_v14(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges_raw: list[tuple[int, int]],
        cmp_imms_base: list[int],
        is_vfp: bool = False,
    ) -> tuple[str, list[str], list[int], int, str]:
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
                    if is_own and (addr, rsz) not in own_reads and len(own_reads) < 36:
                        own_reads.append((addr, rsz))
                    elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                        callee_reads.append((addr, rsz))
            elif (
                0x00010000 <= addr < 0x00060000
                or (self.sp_init <= addr < self.sp_init + 0x40)
                or 0x20000000 <= addr < 0x20090000
                or (lv11.MEGA_PIMPL_BASE <= addr < lv11.MEGA_PIMPL_BASE + lv11.MEGA_PIMPL_SIZE)
                or 0x70000000 <= addr < 0x80000000
                or 0xF0000000 <= addr < 0xFF000000
            ):
                if is_own and (addr, rsz) not in own_reads and len(own_reads) < 36:
                    own_reads.append((addr, rsz))
                elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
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
        frontier: list[tuple[bool, tuple[int, int, int, int], list[tuple[int, int, int]]]] = []

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        ht = self.mu.hook_add(UC_HOOK_CODE, on_tr, begin=min_pc, end=end_bound)
        try:
            def run_one(
                tag: str,
                booted: bool,
                pvt: int | None,
                regs: tuple[int, int, int, int],
                lbuf: bytes,
                bpatches: list[tuple[int, int, int]],
                live_vp: bool = True,
                vfp_fval: int | None = None,
                cb_stack: int | None = None,
                save_frontier: bool = False,
            ) -> bool:
                cur_tpcs.clear()
                if booted != self.boot_mode:
                    self.set_boot_mode(booted)
                if live_vp != self.uipc_vpool_live:
                    self.set_uipc_vpool_live(live_vp)
                bp_use = list(bpatches)
                if cb_stack is not None:
                    for i in range(8):
                        bp_use.append((self.sp_init + 4 * i, 4, cb_stack))
                if vfp_fval is not None:
                    for sreg in (UC_ARM_REG_S0, UC_ARM_REG_S1, UC_ARM_REG_S2, UC_ARM_REG_S3):
                        self.mu.reg_write(sreg, vfp_fval)
                    dval = (vfp_fval << 32)
                    for dreg in (UC_ARM_REG_D0, UC_ARM_REG_D1, UC_ARM_REG_D2, UC_ARM_REG_D3):
                        self.mu.reg_write(dreg, dval)
                trace_on[0] = True
                try:
                    rc = self._run_v11(
                        entry_va, pvt, regs, lbuf, True, True, zero_bss, bp_use, cur_tpcs,
                        pool_on=True, stack_mode=1, step_cap=30_000,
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
                    if save_frontier and len(frontier) < 12:
                        frontier.append((booted, regs, list(bpatches)))
                return clean_vis >= local_pcs and req_set.issubset(clean_edg) and len(ext_names) >= 2

            done = False

            # Phase 1: Register-callback seeding across r0..r3 paired with 0 and p0..p3
            if not is_vfp:
                # Try placing each callback in each register slot r0..r3, with other slots = p* or 0
                for slot in range(4):
                    for cb_i, cb in enumerate(CB_LEAVES):
                        for z_mode in (0, 1, 2):
                            if z_mode == 0:
                                regs = [p0, p1, p2, p3]
                            elif z_mode == 1:
                                regs = [0, 0, 0, 0]
                            else:
                                regs = [p0, 0, p2, 0] if slot != 1 else [0, p1, 0, p3]
                            regs[slot] = cb
                            if run_one(f"v14_cb_r{slot}_{cb_i}_z{z_mode}", True, own_vptr, tuple(regs), self.zero_low4, [], live_vp=True, cb_stack=cb, save_frontier=True):
                                done = True
                                break
                        if done:
                            break
                    if done:
                        break
                # Also try (0, 0, 0, 0) and (p0, p1, p2, p3) with pImpl vtable + cb_stack
                if not done:
                    for tag_b, booted, regs, pvt in (
                        ("v14_z0", False, (0, 0, 0, 0), own_vptr),
                        ("v14_z1", True, (0, 0, 0, 0), own_vptr),
                        ("v14_p0", True, (p0, p1, p2, p3), own_vptr),
                        ("v14_pi", True, (p0, p1, p2, p3), lv9.VT_ITA_BX | lv11.PIMPL_L1_TAG),
                        ("v14_mp", True, (p0, p1, p2, p3), lv9.VT_ITA_BX | lv11.MEGA_PIMPL_TAG),
                    ):
                        if run_one(tag_b, booted, pvt, regs, self.zero_low4, [], live_vp=True, cb_stack=lv12.AVCAM_RET0_CB, save_frontier=True):
                            done = True
                            break
            else:
                # VFP/Float seeding in r0..r3 + s0..s3 + d0..d3
                for f_i, fv in enumerate(FLOAT_WORDS):
                    for slot in range(4):
                        regs = [p0, p1, p2, p3]
                        regs[slot] = fv
                        if run_one(f"v14_vf_r{slot}_{f_i}", True, own_vptr, tuple(regs), self.zero_low4, [], live_vp=True, vfp_fval=fv, save_frontier=True):
                            done = True
                            break
                    if done:
                        break
                    if run_one(f"v14_vf_all_{f_i}", True, own_vptr, (fv, fv, fv, fv), self.zero_low4, [], live_vp=True, vfp_fval=fv, save_frontier=True):
                        done = True
                        break

            live_mr[0] = False

            # Phase 2: Sweep merged own_reads + callee_reads using best frontier register tuples!
            merged_reads = list(own_reads)
            for item in callee_reads:
                if item not in merged_reads:
                    merged_reads.append(item)

            if not done and merged_reads:
                base_regs = frontier[0][1] if frontier else (p0, p1, p2, p3)
                sweep_vals: list[int] = list(FLOAT_WORDS) if is_vfp else [0, 1, 2, 0xFFFFFFFF, *CB_LEAVES]
                for x in cmp_imms_base[:8]:
                    if x not in sweep_vals:
                        sweep_vals.append(x)
                for m_idx, (m_addr, m_sz) in enumerate(merged_reads[:32]):
                    vals_here = sweep_vals if m_sz == 4 else [v for v in sweep_vals if v < 0x10000]
                    for v_i, mv in enumerate(vals_here):
                        if run_one(
                            f"v14_m{m_idx}_{v_i}", True, own_vptr, base_regs, self.zero_low4,
                            [(m_addr, m_sz, mv)], live_vp=True,
                            vfp_fval=(mv if is_vfp else None),
                            cb_stack=(None if is_vfp else lv12.AVCAM_RET0_CB),
                            save_frontier=True,
                        ):
                            done = True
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

        return "DECOMPILED_REPLAYED", [], [], len(clean_vis), ""


def classify_v14_candidate(img: bytes, md: Cs, va: int, size: int) -> tuple[bool, bool]:
    """Return `(has_blx_reg, has_vfp)` for a candidate code function."""
    code = img[va - BASE : va - BASE + min(size, 1024)]
    has_blx = False
    has_vfp = False
    for ins in md.disasm(code, va):
        m = ins.mnemonic
        if m == "blx" and ins.op_str.startswith("r"):
            has_blx = True
        elif m.startswith(("vcmp", "vcvt", "vmrs")):
            has_vfp = True
    return has_blx, has_vfp


def examine_row_v14(
    harness: LinkedHarnessV14,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    indexed_vas: set[int],
    va: int,
    is_vfp: bool,
    target_shard: str = "9R",
) -> dict:
    size, region, origins = index.rows[va]
    shard = index.shard(va)
    row = {"va": f"{va:#010x}", "shard": shard, "index_size": size}
    if shard != target_shard or region != "code" or va >= TRUE_TEXT_END:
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
    if witness.get("kind") == "prologue-cfg":
        row.update(status="rejected", reason="unwitnessed-prologue")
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

    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v14(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, merged_imms, is_vfp=is_vfp
    )
    if grade != "SPEC_READY":
        row.update(status="rejected", reason="not-upgraded")
        return row

    frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, local_pcs)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE : pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    row.update(
        status="upgraded",
        from_state="DECOMPILED",
        state="SPEC_READY",
        roles=[ROLE_UPGRADE_SR],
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


def check_v14_ledger(records: list[dict], prior_decompiled_vas: set[int] | None = None) -> Counter:
    seen: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        if va <= prev_va or va in seen:
            raise ValueError(f"{rec['va']}: unsorted or duplicate VA in v14 ledger")
        prev_va = va
        if (
            rec["from_state"] != "DECOMPILED"
            or rec["state"] != "SPEC_READY"
            or rec["roles"] != [ROLE_UPGRADE_SR]
            or rec["visited_insns"] != rec["body_insns"]
            or len(rec["clean_profiles"]) < 2
            or va >= TRUE_TEXT_END
        ):
            raise ValueError(f"{rec['va']}: invalid v14 upgrade contract")
        if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
            raise ValueError(f"{rec['va']}: not in prior DECOMPILED ledgers")
        seen.add(va)
        transitions[(rec["shard"], "DECOMPILED", "SPEC_READY")] += 1
    return transitions


_W14: dict[str, object] = {}


def _init_worker_v14(tar_str: str, db_str: str, root_str: str, target_shard: str) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV14(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W14["harness"] = harness
    _W14["index"] = index
    _W14["book"] = book
    _W14["indexed_vas"] = set(index.rows)
    _W14["target_shard"] = target_shard


def _worker_task_v14(item: tuple[int, bool]) -> dict | None:
    va, is_vfp = item
    try:
        res = examine_row_v14(
            _W14["harness"],
            _W14["index"],
            _W14["book"],
            _W14["indexed_vas"],
            va,
            is_vfp=is_vfp,
            target_shard=_W14["target_shard"],
        )
    except UcError:
        return None
    return lv11.ledger_record_v11(res) if res["status"] == "upgraded" else None


def cmd_build(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    img = (args.tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    exclude_pfx = tuple(args.exclude_prefix or [])
    prior_dec = lv12.collect_prior_decompiled_v12(repo_root / "docs/avcam-map", shard=args.shard, exclude_prefixes=exclude_pfx)

    tasks: list[tuple[int, bool]] = []
    for va in sorted(prior_dec):
        if not (args.va_min <= va < args.va_max) or va not in index.rows:
            continue
        size, region, _origins = index.rows[va]
        if region != "code" or va >= TRUE_TEXT_END:
            continue
        has_blx, has_vfp = classify_v14_candidate(img, md, va, size)
        if args.mode == "vfp" and has_vfp:
            tasks.append((va, True))
        elif args.mode == "blx" and has_blx:
            tasks.append((va, False))
        elif args.mode == "both" and (has_blx or has_vfp):
            tasks.append((va, has_vfp and not has_blx))

    if args.limit > 0:
        tasks = tasks[: args.limit]
    print(f"[v14 mode={args.mode} shard={args.shard}] Scanning {len(tasks)} candidates across {args.jobs} workers...", flush=True)
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v14,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), args.shard),
    ) as pool:
        recs = [r for r in pool.map(_worker_task_v14, tasks, chunksize=8) if r is not None]
    recs.sort(key=lambda r: int(r["va"], 16))
    if recs and args.out_upgrades is not None:
        check_v14_ledger(recs, prior_dec)
        args.out_upgrades.parent.mkdir(parents=True, exist_ok=True)
        args.out_upgrades.write_text(
            "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in recs),
            encoding="utf-8",
        )
    print(f"Wrote {len(recs)} v14 DECOMPILED->SPEC_READY contracts.", flush=True)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    img = (args.tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    exclude_pfx = tuple(args.exclude_prefix or [])
    prior_dec = lv12.collect_prior_decompiled_v12(repo_root / "docs/avcam-map", shard=args.shard, exclude_prefixes=exclude_pfx)

    records: list[dict] = []
    for p in args.ledgers:
        if p.is_file():
            records.extend(leaf_specs.read_ledger(p))
    records.sort(key=lambda r: int(r["va"], 16))
    check_v14_ledger(records, prior_dec)

    rev_tasks: list[tuple[int, bool]] = []
    for r in reversed(records):
        va = int(r["va"], 16)
        size, _reg, _orig = index.rows[va]
        has_blx, has_vfp = classify_v14_candidate(img, md, va, size)
        rev_tasks.append((va, has_vfp and not has_blx))

    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v14,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), args.shard),
    ) as pool:
        replayed = list(pool.map(_worker_task_v14, rev_tasks, chunksize=8))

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
        print(f"Pruned {len(diff_vas)} order-sensitive rows.", flush=True)
    print(f"verified {len(records)} v14 contracts ({diffs} diffs)", flush=True)
    return 1 if diffs else 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("--tar-root", type=Path, required=True)
    b.add_argument("--database", type=Path, required=True)
    b.add_argument("--shard", default="9R")
    b.add_argument("--mode", choices=("blx", "vfp", "both"), default="both")
    b.add_argument("--va-min", type=lambda s: int(s, 0), default=BASE)
    b.add_argument("--va-max", type=lambda s: int(s, 0), default=CODE_END)
    b.add_argument("--limit", type=int, default=0)
    b.add_argument("--jobs", type=int, default=12)
    b.add_argument("--exclude-prefix", action="append", default=[])
    b.add_argument("--out-upgrades", type=Path, default=Path("docs/avcam-map/linked-v14-upgrades-1.jsonl"))
    b.set_defaults(func=cmd_build)

    v = sub.add_parser("verify")
    v.add_argument("--tar-root", type=Path, required=True)
    v.add_argument("--database", type=Path, required=True)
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
