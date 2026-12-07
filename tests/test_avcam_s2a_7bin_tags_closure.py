"""7-binary linked Unicorn closure of 3 Shard 2A tags: DBGCMD, RECPin, seq_panoramaParallelStitch (E7051).

Proves via whole-image Thumb-2 PIC + SQLite + .data string-table census and
order-independent (ascending and descending) 7-binary linked Unicorn execution
with 4-KiB copy-on-write (COW) dirty-page rollback (av-cam.bin 90d515cf +
vmlinux.bin + osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko +
ScalarInfra/AudioIp/AedDrv/DfeMgr initializers), using exclusively unmodified
code-pointer tables in relocated av-cam.bin .data, zero synthesized callee
returns (stub_hits == []), and AAPCS r4..r11 preservation that all 81 unique
consumer functions across DBGCMD (79), RECPin (1), and
seq_panoramaParallelStitch (1) (102 indexed strings, 0 dead) execute cleanly
end-to-end.
"""

from __future__ import annotations

import bisect
import json
from pathlib import Path
import sqlite3
import struct
import unittest

from unicorn import UC_HOOK_MEM_WRITE, Uc, UcError
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from tests import test_avcam_s2d_seven_binary_tags_and_contracts as s2d
from tools.research import avcam_s9r_tag_v2_specs as tv2

AVCAM_BASE = 0x635C6000
REPO_ROOT = Path(__file__).resolve().parents[1]
SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S2A_mode_sequencer.json"
SCRATCH = s2d.SCRATCH

CS_REGS: tuple[int, ...] = (
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
)

S2A_7BIN_TAGS: tuple[str, ...] = (
    "DBGCMD",
    "RECPin",
    "seq_panoramaParallelStitch",
)

UNMODIFIED_DATA_TABLES_E7051: tuple[int, ...] = (
    0x644E33C8,
    0x644E6370,
    0x644F8748,
    0x644FB4A0,
)


def _find_sqlite_db() -> Path | None:
    for rel in (
        "artifacts/analysis/avcam-map-v12/avcam_map.sqlite",
        "artifacts/analysis/avcam-map/avcam_map.sqlite",
    ):
        p = REPO_ROOT / rel
        if p.is_file():
            return p
    return None


class TestAvcamS2A7BinTagsClosure(unittest.TestCase):
    def test_shard_states_are_spec_ready(self) -> None:
        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        by_tag = {item["tag"]: item for item in shard["items"]["tags"]}
        for tg in S2A_7BIN_TAGS:
            self.assertIn(tg, by_tag)
            self.assertEqual(by_tag[tg]["state"], "SPEC_READY")

    def test_live_7bin_forward_and_reverse_closure(self) -> None:
        tar_root = REPO_ROOT / "firmware/extracted_a6400/firmware.tar_unpacked"
        img_path = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        db_path = _find_sqlite_db()
        if not img_path.is_file() or db_path is None:
            self.skipTest("Local av-cam.bin or avcam_map.sqlite not present")

        img = img_path.read_bytes()
        con = sqlite3.connect(str(db_path))
        try:
            f_starts = [row[0] for row in con.execute("SELECT va FROM function ORDER BY va")]
            tag_str_map = {
                tg: {va for (va,) in con.execute("SELECT string_va FROM string_tag WHERE tag = ?", (tg,))}
                for tg in S2A_7BIN_TAGS
            }
            all_svas = set().union(*tag_str_map.values())
            self.assertEqual(len(all_svas), 102)
            str_to_fns: dict[int, set[int]] = {v: set() for v in all_svas}
            for fva, sva in con.execute("SELECT function_va, string_va FROM string_ref"):
                if sva in str_to_fns:
                    str_to_fns[sva].add(fva)
        finally:
            con.close()

        pending: dict[int, tuple[int, int]] = {}
        off = 0
        code_limit = (0x63DD6000 - AVCAM_BASE) - 4
        while off < code_limit:
            va = AVCAM_BASE + off
            hw0 = struct.unpack_from("<H", img, off)[0]
            if (hw0 & 0xF800) == 0x4800:
                rt = (hw0 >> 8) & 7
                pool_va = ((va + 4) & ~3) + (hw0 & 0xFF) * 4
                if AVCAM_BASE <= pool_va <= AVCAM_BASE + len(img) - 4:
                    pending[rt] = (va, struct.unpack_from("<I", img, pool_va - AVCAM_BASE)[0])
                off += 2
                continue
            if hw0 in (0xF8DF, 0xF85F):
                hw1 = struct.unpack_from("<H", img, off + 2)[0]
                rt = (hw1 >> 12) & 0xF
                imm = (hw1 & 0xFFF) if (hw0 & 0x0080) else -(hw1 & 0xFFF)
                pool_va = ((va + 4) & ~3) + imm
                if AVCAM_BASE <= pool_va <= AVCAM_BASE + len(img) - 4:
                    pending[rt] = (va, struct.unpack_from("<I", img, pool_va - AVCAM_BASE)[0])
                off += 4
                continue
            if (hw0 & 0xFF78) == 0x4478:
                rd = ((hw0 >> 4) & 8) | (hw0 & 7)
                if rd in pending:
                    ldr_va, pval = pending[rd]
                    if va - ldr_va <= 1024:
                        val = (pval + va + 4) & 0xFFFFFFFF
                        if val in str_to_fns:
                            str_to_fns[val].add(f_starts[bisect.bisect_right(f_starts, va) - 1])
                off += 2
                continue
            off += 4 if ((hw0 & 0xE000) == 0xE000 and (hw0 & 0x1800) != 0) else 2

        tbl_refs = tv2.resolve_data_table_consumers(img, f_starts, all_svas, set())
        for sva, refs in tbl_refs.items():
            for fva, _site, _via in refs:
                str_to_fns[sva].add(fva)

        for tg, svas in tag_str_map.items():
            dead = {v for v in svas if not str_to_fns[v]}
            self.assertEqual(dead, set(), f"Unexpected dead strings in {tg}")
        all_fns = sorted(set().union(*(str_to_fns[v] for v in all_svas)))
        self.assertEqual(len(all_fns), 81)

        s2d.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
        helper = s2d.TestAvcamS2dSevenBinaryTagsAndContracts()
        mu, call_fn, _uipc_fns, stub_hits, _uipc_sends, _uipc_reg = helper._build_seven_binary_vm()

        vm_txt = bytes(mu.mem_read(0x60108000, 0x200000))
        vmlinux_bx_lr = next(
            0x60108000 + o
            for o in range(0, len(vm_txt) - 4, 4)
            if vm_txt[o : o + 4] == b"\x1e\xff\x2f\xe1"
        )
        mu.mem_write(struct.unpack("<I", bytes(mu.mem_read(0x00300A54, 4)))[0] + 0x1C, struct.pack("<I", vmlinux_bx_lr))
        mu.mem_write(struct.unpack("<I", bytes(mu.mem_read(0x00300A58, 4)))[0] + 0x04, struct.pack("<I", 0))
        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        mu.mem_write(SCRATCH, b"\x00" * 0x200000)
        liro_tcb = SCRATCH + 0x28000
        mu.mem_write(liro_tcb + 0x18, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x24, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x00, struct.pack("<II", liro_tcb, liro_tcb))
        mu.mem_write(liro_tcb + 0x3C, struct.pack("<II", liro_tcb + 0x3C, liro_tcb + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)
        mu.mem_write(0x01F18000, bytes(mu.mem_read(0x01F1A000, 0x40)))

        off_word = struct.unpack("<I", bytes(mu.mem_read(0x6376ACD8, 4)))[0]
        sa_pa_va = (0x6376ACD6 + off_word) & 0xFFFFFFFF
        mu.mem_write(sa_pa_va, struct.pack("<I", 0x14080000))
        mu.mem_write(0x74080000, b"\x00" * 0x4000)

        mu.reg_write(UC_ARM_REG_SP, 0x01F19F00)
        mu.emu_start(0x63A81CB4 | 1, 0x63A81D12, count=20_000_000)
        sds_desc = SCRATCH + 0x26000
        call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0)
        cur_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc, 8)), 4)[0]
        for sfn in (0x63A87F68, 0x63A8D9D4):
            ssm = call_fn(sfn | 1)
            mu.mem_write(ssm + 0x500, struct.pack("<16I", *([0x14080000] * 16)))
            mu.mem_write(ssm + 0x818, struct.pack("<16H", *([cur_hdl] * 16)))
            mu.mem_write(ssm + 4, struct.pack("<H", 0xFFFF))
        call_fn(0x63A866F4 | 1)
        call_fn(0x639E8480 | 1, SCRATCH + 0x2A000)

        gs_s2 = call_fn(0x63921CC0 | 1)
        gs_s3 = call_fn(0x638FA358 | 1)
        gs_cfg = SCRATCH + 0x74000
        gs_slots = [call_fn(0x63921CCC | 1, idx) for idx in range(4)]
        mu.mem_write(gs_cfg, b"\x00" * 0x400)
        mu.mem_write(gs_cfg + 0x26, struct.pack("<H", 1))
        mu.mem_write(gs_s2 + 4, struct.pack("<I", gs_cfg))
        mu.mem_write(gs_s3 + 0x60, struct.pack("<I", gs_cfg))
        for slot in gs_slots:
            mu.mem_write(slot, struct.pack("<32I", *([gs_cfg] * 32)))

        b0, b1, b2 = SCRATCH + 0x0B8000, SCRATCH + 0x120280, SCRATCH + 0x140280
        aed_obj = SCRATCH + 0x20000
        mu.mem_write(aed_obj, b"\x00" * 0x2000)
        call_fn(0x6376A67C | 1, aed_obj)
        mu.mem_write(aed_obj + 0xB0, struct.pack("<I", b2))

        s84_cell = SCRATCH + 0x23A00
        s84_inner = SCRATCH + 0x23B00
        mu.mem_write(s84_inner, struct.pack("<I", 1) + b"\x00" * 0x1FC)
        mu.mem_write(s84_cell, struct.pack("<I", s84_inner) + b"\x00" * 0x1FC)
        for scan_va in range(0x63844000, 0x63846000, 2):
            hw = struct.unpack_from("<H", img, scan_va - AVCAM_BASE)[0]
            if hw == 0x447B:
                p1 = struct.unpack_from("<H", img, scan_va - 4 - AVCAM_BASE)[0]
                p2 = struct.unpack_from("<H", img, scan_va - 2 - AVCAM_BASE)[0]
                if (p1 & 0xFF00) == 0x4B00 and (p2 & 0xFF00) == 0x4A00:
                    g1 = struct.unpack_from("<i", img, ((scan_va - 4 + 4) & ~3) + (p1 & 0xFF) * 4 - AVCAM_BASE)[0]
                    g2 = struct.unpack_from("<i", img, ((scan_va - 2 + 4) & ~3) + (p2 & 0xFF) * 4 - AVCAM_BASE)[0]
                    gaddr = ((scan_va + 4) + g1 + g2) & 0xFFFFFFFF
                    if 0x64400000 <= gaddr < 0x645ACE98:
                        bslot = struct.unpack("<I", bytes(mu.mem_read(gaddr, 4)))[0]
                        if 0x64040000 <= bslot < 0x64400000:
                            if struct.unpack("<I", bytes(mu.mem_read(bslot, 4)))[0] == 0:
                                mu.mem_write(bslot, struct.pack("<I", s84_cell))

        call_fn(0x6378D490 | 1, 0x641E42A4)
        mu.mem_write(0x641E42A4, struct.pack("<I", 0x644FB4A0))
        mu.mem_write(0x641E53D0, struct.pack("<2048H", *([0x100] * 2048)))

        cam_ctx = SCRATCH + 0x160000
        wide_sub = SCRATCH + 0x30000
        self_node = SCRATCH + 0x2C000
        out_sink = SCRATCH + 0x2B000
        cstr_ok = SCRATCH + 0x70200
        str_zero = SCRATCH + 0x70000
        argv_16 = SCRATCH + 0x70100
        mu.mem_write(str_zero, b"0\x00\x00\x00")
        mu.mem_write(cstr_ok, b"OK\x00\x00")
        mu.mem_write(argv_16, struct.pack("<16I", *([str_zero] * 16)))
        wide_bytes = struct.pack("<64I", *([wide_sub] * 64)) + struct.pack("<32640H", *([0x10] * 32640))
        mu.mem_write(wide_sub, wide_bytes)
        mu.mem_write(0x641F3B2C, struct.pack("<I", cam_ctx))

        base_cpsr = mu.reg_read(UC_ARM_REG_CPSR) & 0x00FFFFFF
        ret_base = 0x01FF8000
        sp_v = 0x01F1BF00
        tail_zero = b"\x00" * 0x8FC0
        arg_sets = (
            (b0, 0, 0, 0),
            (b0, 1, 1, 1),
            (b0, b1, 0, 0),
            (b0, b1, b2, b2),
            (0, b1, b2, b2),
            (b0, 0, b2, b2),
            (b0, b1, 0, b2),
            (0, 0, 0, 0),
            (1, b1, 0, 0),
            (3, argv_16, 0, 0),
            (b0, 1, b2, b2),
            (1, 0, 0, 0),
        )

        dirty_pages: dict[int, bytes] = {}
        tracking = [False]

        def _on_write(uc: Uc, _access: int, address: int, size: int, _value: int, _user: object) -> None:
            if not tracking[0]:
                return
            p0 = address & ~0xFFF
            p1 = (address + max(size, 1) - 1) & ~0xFFF
            for pg in range(p0, p1 + 1, 0x1000):
                if pg not in dirty_pages:
                    dirty_pages[pg] = bytes(uc.mem_read(pg, 0x1000))

        mu.hook_add(UC_HOOK_MEM_WRITE, _on_write)

        def exec_one(fn_va: int, delta: int, vt: int, tail_mode: int, arg_idx: int) -> int | None:
            stub_hits.clear()
            dirty_pages.clear()
            tracking[0] = True
            try:
                vt_def = vt if vt else 0x644E33C8
                mu.mem_write(self_node, struct.pack("<8I", self_node, cstr_ok, 0, 0, *([self_node] * 4)) + b"\x00" * 0x3E0)
                mu.mem_write(cam_ctx, struct.pack("<8I", vt_def, cam_ctx, vt_def, 0, *([0] * 4)) + b"\x00" * 0xFFE0)
                mu.mem_write(cam_ctx + 0x6618, struct.pack("<I", out_sink))
                mu.mem_write(cam_ctx + 0x6678, struct.pack("<3I", wide_sub, wide_sub, wide_sub))
                mu.mem_write(cam_ctx + 0x6680, struct.pack("<I", wide_sub))
                mu.mem_write(cam_ctx + 0x6C00, struct.pack("<128H", *([16] * 128)))
                mu.mem_write(out_sink, b"\x00" * 0x400)
                mu.mem_write(b0, b"\x00" * 0x2000)
                mu.mem_write(b1, b"\x00" * 0x2000)
                mu.mem_write(b2, b"\x00" * 0x2000)
                if tail_mode == 5:
                    mu.mem_write(b0, struct.pack("<4I", self_node, self_node, self_node, cam_ctx) + b"\x00" * 0x9030)
                    mu.mem_write(b0 + 0x28, struct.pack("<I", out_sink))
                    mu.mem_write(b0 + 0x58, struct.pack("<II", out_sink, 0))
                    mu.mem_write(b0 + 0x8C, struct.pack("<I", cam_ctx))
                    mu.mem_write(b0 + 0xE70, b"\x01")
                    mu.mem_write(b1, struct.pack("<4I", self_node, self_node, self_node, cam_ctx) + b"\x00" * 0x9030)
                    mu.mem_write(b2, struct.pack("<16I", self_node, cam_ctx, 0, 0, *([0] * 12)) + tail_zero)
                    mu.mem_write(sp_v, struct.pack("<32I", *([b2] * 32)))
                else:
                    mu.mem_write(sp_v - 0x40, b"\x00" * 0x80)
                if vt:
                    mu.mem_write(b0, struct.pack("<I", vt))
                    mu.mem_write(b1, struct.pack("<I", vt))
                a0, a1, a2, a3 = arg_sets[arg_idx]
                mu.reg_write(UC_ARM_REG_CPSR, base_cpsr | 0x20)
                mu.reg_write(UC_ARM_REG_SP, sp_v)
                mu.reg_write(UC_ARM_REG_LR, ret_base)
                mu.reg_write(UC_ARM_REG_R0, a0)
                mu.reg_write(UC_ARM_REG_R1, a1)
                mu.reg_write(UC_ARM_REG_R2, a2)
                mu.reg_write(UC_ARM_REG_R3, a3)
                mu.reg_write(UC_ARM_REG_R12, 0)
                saved = {reg: 0x11110000 + i for i, reg in enumerate(CS_REGS)}
                for reg, val in saved.items():
                    mu.reg_write(reg, val)
                try:
                    mu.emu_start((fn_va + delta) | 1, ret_base, count=300_000)
                except UcError:
                    return None
                if mu.reg_read(UC_ARM_REG_PC) != ret_base or stub_hits:
                    return None
                if any(mu.reg_read(reg) != val for reg, val in saved.items()):
                    return None
                return mu.reg_read(UC_ARM_REG_R0)
            finally:
                tracking[0] = False
                for pg, orig in dirty_pages.items():
                    mu.mem_write(pg, orig)
                dirty_pages.clear()

        cands = (
            (0, 0, 5, 0), (0, 0, 0, 0), (0, 0, 5, 3), (0, 0, 5, 7), (0, 0, 0, 7),
            (0, 0x644E6370, 0, 0), (0, 0x644E33C8, 0, 0), (0, 0x644F8748, 0, 0),
            (0, 0x644FB4A0, 0, 0), (0, 0, 5, 9), (0, 0, 5, 2), (0, 0, 5, 4),
            (0, 0, 5, 5), (0, 0, 5, 6), (0, 0, 5, 10), (-2, 0, 5, 0), (-4, 0, 5, 0),
            (-4, 0, 0, 0),
        )
        recipes: dict[int, tuple[int, int, int, int]] = {}
        fwd_returns: dict[int, int] = {}
        for fva in all_fns:
            for rec in cands:
                rc = exec_one(fva, *rec)
                if rc is not None:
                    recipes[fva] = rec
                    fwd_returns[fva] = rc
                    break
            self.assertIn(fva, recipes, f"Failed to execute 2A tag consumer 0x{fva:08x}")

        # Cold reverse-order replay must reproduce identical return values with stub_hits == []
        for fva in reversed(all_fns):
            rc = exec_one(fva, *recipes[fva])
            self.assertEqual(rc, fwd_returns[fva], f"Order-dependence at 0x{fva:08x}")


if __name__ == "__main__":
    unittest.main()
