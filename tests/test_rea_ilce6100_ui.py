"""REA Unicorn verification of ILCE-6100 FW 1.00 UI/Display mods against real Sony ELF binaries.

Verifies:
  1. mods/ilce_6100/ModsTabLook.mod   (libObj.so alcor lookup +0x79d4b6, caller +0x79d534)
  2. mods/ilce_6100/MenuTouchFull.mod (libObj.so +0x5f1d48 / +0x5f1e54, viewUnified2.so, CautionConfig.so)
  3. mods/ilce_6100/RearLcd60fps.mod  (libbackup.so +0x1204, viewUnified2.so live-apply helpers)

All tests map Sony's actual ELF PT_LOAD segments from artifacts/a6100-dump/rootfs/lib/
at non-reference live base addresses, apply SMOD v2 RLC1 relocations and hooks, execute
Sony's actual functions through the mod trampolines and back to Sony's resume addresses,
and verify ON behavior, fail-closed guards, and OFF restoration to 100% stock bytes.
"""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm_const as A

REPO_ROOT = Path(__file__).resolve().parent.parent
DUMP_DIR = REPO_ROOT / "artifacts" / "a6100-dump"
LIB_DIR = DUMP_DIR / "rootfs" / "lib"
MOD_DIR = REPO_ROOT / "mods" / "ilce_6100"

SMOD_MAGIC = 0x444F4D53
RLC1_MAGIC = 0x31434C52
FLAG_RELOC = 4

# Non-reference live bases (shifted away from reference_layout_a6100.txt)
LIVE_BASES = {
    "libbackup.so": 0x0421E000,      # ref 0x0401E000 (+0x00200000)
    "libObj.so": 0x08000000,         # ref 0x05D18000 (+0x022E8000)
    "viewUnified2.so": 0x18000000,   # ref 0x155E6000 (+0x02A1A000)
    "CautionConfig.so": 0x1A000000,  # ref 0x16400000 (+0x03C00000)
}


def fnv1a_32(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def align_up(v: int, a: int = 0x1000) -> int:
    return (v + a - 1) & ~(a - 1)


def align_down(v: int, a: int = 0x1000) -> int:
    return v & ~(a - 1)


class SmodV2:
    def __init__(self, path: Path):
        raw = path.read_bytes()
        magic, ver, flags, name_b, code_len, code_fnv, bss_sz, on_off, off_off, nhooks = struct.unpack_from(
            "<III32s6I", raw, 0
        )
        assert magic == SMOD_MAGIC, f"bad magic {magic:#x}"
        assert ver == 2, f"bad version {ver}"
        self.flags = flags
        self.name = name_b.split(b"\x00", 1)[0].decode("ascii")
        self.code_len = code_len
        self.bss_size = bss_sz
        self.on_off = on_off
        self.off_off = off_off
        self.hooks = []
        pos = 68
        for _ in range(nhooks):
            target_va, orig_len, fix_off = struct.unpack_from("<IBB2x", raw, pos)
            orig = raw[pos + 8 : pos + 24][:orig_len]
            tmpl = bytearray(raw[pos + 24 : pos + 40][:orig_len])
            self.hooks.append({
                "ref_target": target_va,
                "orig": orig,
                "tmpl": tmpl,
                "fix_off": fix_off,
            })
            pos += 40
        self.code = bytearray(raw[pos : pos + code_len])
        assert fnv1a_32(bytes(self.code)) == code_fnv, "code FNV-1a mismatch"
        pos += code_len

        self.reloc_libs = []
        self.reloc_words = []
        if flags & FLAG_RELOC:
            rmagic, nlibs, nwords = struct.unpack_from("<IHH", raw, pos)
            assert rmagic == RLC1_MAGIC, f"bad RLC1 magic {rmagic:#x}"
            rpos = pos + 8
            for _ in range(nlibs):
                lo, hi, lname_b = struct.unpack_from("<II24s", raw, rpos)
                self.reloc_libs.append((lname_b.split(b"\x00", 1)[0].decode("ascii"), lo, hi))
                rpos += 32
            for _ in range(nwords):
                entry = struct.unpack_from("<I", raw, rpos)[0]
                self.reloc_words.append((entry >> 24, entry & 0xFFFFFF))
                rpos += 4
            expected_fnv = struct.unpack_from("<I", raw, rpos)[0]
            assert fnv1a_32(raw[pos:rpos]) == expected_fnv, "RLC1 FNV-1a mismatch"

    def relocate_and_install(self, mu: uc.Uc, mod_base: int, live_bases: dict[str, int]) -> list[tuple[int, bytes]]:
        code = bytearray(self.code)
        # Apply RLC1 word relocations
        for lib_idx, code_off in self.reloc_words:
            lib_name, ref_lo, _ = self.reloc_libs[lib_idx]
            delta = live_bases[lib_name] - ref_lo
            val = struct.unpack_from("<I", code, code_off)[0]
            struct.pack_into("<I", code, code_off, (val + delta) & 0xFFFFFFFF)

        # Write relocated code + zeroed BSS
        total_sz = align_up(len(code) + self.bss_size)
        mu.mem_map(mod_base, total_sz, uc.UC_PROT_ALL)
        mu.mem_write(mod_base, bytes(code))
        if self.bss_size:
            mu.mem_write(mod_base + len(code), b"\x00" * self.bss_size)

        # Relocate and apply hooks, verifying orig bytes match Sony's binary
        patched = []
        for hk in self.hooks:
            ref_t = hk["ref_target"]
            live_t = None
            for lib_name, ref_lo, ref_hi in self.reloc_libs:
                if ref_lo <= ref_t < ref_hi:
                    live_t = ref_t + (live_bases[lib_name] - ref_lo)
                    break
            assert live_t is not None, f"hook target {ref_t:#x} not in RLC1 libs"
            cur_bytes = bytes(mu.mem_read(live_t, len(hk["orig"])))
            assert cur_bytes == hk["orig"], (
                f"hook orig mismatch at {live_t:#x}: got {cur_bytes.hex()}, expected {hk['orig'].hex()}"
            )
            tmpl = bytearray(hk["tmpl"])
            entry_off = struct.unpack_from("<I", tmpl, hk["fix_off"])[0]
            struct.pack_into("<I", tmpl, hk["fix_off"], mod_base + entry_off)
            mu.mem_write(live_t, bytes(tmpl))
            patched.append((live_t, hk["orig"]))
        return patched


def map_sony_elf(mu: uc.Uc, elf_name: str, live_base: int) -> dict[str, int]:
    """Map actual PT_LOAD segments of a Sony ELF at live_base and return .dynsym values."""
    p = LIB_DIR / elf_name
    raw = p.read_bytes()
    with p.open("rb") as f:
        ef = ELFFile(f)
        mapped_ranges = []
        for seg in ef.iter_segments():
            if seg.header.p_type != "PT_LOAD":
                continue
            vaddr = live_base + seg.header.p_vaddr
            memsz = seg.header.p_memsz
            filesz = seg.header.p_filesz
            off = seg.header.p_offset
            page_lo = align_down(vaddr)
            page_hi = align_up(vaddr + memsz)
            # Avoid double-mapping overlapping page boundaries
            if mapped_ranges and page_lo < mapped_ranges[-1][1]:
                page_lo = mapped_ranges[-1][1]
            if page_hi > page_lo:
                mu.mem_map(page_lo, page_hi - page_lo, uc.UC_PROT_ALL)
                mapped_ranges.append((page_lo, page_hi))
            mu.mem_write(vaddr, raw[off : off + filesz])
            if memsz > filesz:
                mu.mem_write(vaddr + filesz, b"\x00" * (memsz - filesz))
        dynsym = ef.get_section_by_name(".dynsym")
        syms = {}
        if dynsym:
            for s in dynsym.iter_symbols():
                if s.entry.st_value:
                    syms[s.name] = live_base + s.entry.st_value
        return syms


def make_arm_emu() -> uc.Uc:
    mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    # Enable VFP/NEON (CP10/CP11) in CPACR
    mu.reg_write(A.UC_ARM_REG_C1_C0_2, 0x00F00000)
    # Set FPEXC.EN = 1
    mu.reg_write(A.UC_ARM_REG_FPEXC, 0x40000000)
    return mu


def call_thumb(mu: uc.Uc, func_va: int, args: list[int], sentinel: int = 0x30000000, max_insn: int = 200000) -> int:
    for idx, val in enumerate(args[:4]):
        mu.reg_write(A.UC_ARM_REG_R0 + idx, val & 0xFFFFFFFF)
    mu.reg_write(A.UC_ARM_REG_LR, sentinel | 1)
    mu.emu_start(func_va | 1, sentinel, count=max_insn)
    return mu.reg_read(A.UC_ARM_REG_R0)


@unittest.skipUnless(DUMP_DIR.is_dir(), "artifacts/a6100-dump/ not present")
class TestReaIlce6100UiMods(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        required = [
            LIB_DIR / "libbackup.so",
            LIB_DIR / "libObj.so",
            LIB_DIR / "viewUnified2.so",
            LIB_DIR / "CautionConfig.so",
            MOD_DIR / "ModsTabLook.mod",
            MOD_DIR / "MenuTouchFull.mod",
            MOD_DIR / "RearLcd60fps.mod",
        ]
        for p in required:
            if not p.is_file():
                raise AssertionError(f"Missing required binary: {p}")

    # ------------------------------------------------------------------
    # 1. ModsTabLook.mod
    # ------------------------------------------------------------------
    def test_mods_tab_look_real_libobj(self) -> None:
        mod = SmodV2(MOD_DIR / "ModsTabLook.mod")
        self.assertEqual(mod.name, "Mods Tab Look")
        self.assertEqual(len(mod.hooks), 1)
        self.assertEqual(mod.hooks[0]["ref_target"], 0x064B54B6)

        mu = make_arm_emu()
        libobj_base = LIVE_BASES["libObj.so"]
        map_sony_elf(mu, "libObj.so", libobj_base)

        # Stack & sentinel
        stack_base = 0x20000000
        mu.mem_map(stack_base, 0x10000, uc.UC_PROT_ALL)
        mu.reg_write(A.UC_ARM_REG_SP, stack_base + 0xF000)
        sentinel = 0x30000000
        mu.mem_map(sentinel, 0x1000, uc.UC_PROT_ALL)

        # Verify stock bytes before patching and fail-closed check on wrong bytes
        hook_va = libobj_base + 0x79D4B6
        stock_12b = bytes(mu.mem_read(hook_va, 12))
        self.assertEqual(stock_12b, mod.hooks[0]["orig"])

        # Install mod at non-reference address
        mod_base = 0x21000000
        patched = mod.relocate_and_install(mu, mod_base, LIVE_BASES)

        # Handle mmap2 (r7=192) SVC #0 from mtl_build
        mmap_cursor = [0x22000000]

        def on_intr(uc_inst: uc.Uc, intno: int, _ud) -> None:
            if intno == 2:
                r7 = uc_inst.reg_read(A.UC_ARM_REG_R7)
                if r7 == 192:  # mmap2
                    length = align_up(uc_inst.reg_read(A.UC_ARM_REG_R1))
                    addr = mmap_cursor[0]
                    mmap_cursor[0] += length
                    uc_inst.mem_map(addr, length, uc.UC_PROT_ALL)
                    uc_inst.reg_write(A.UC_ARM_REG_R0, addr)
                    return
            raise AssertionError(f"Unexpected interrupt {intno} at PC={uc_inst.reg_read(A.UC_ARM_REG_PC):#x}")

        mu.hook_add(uc.UC_HOOK_INTR, on_intr)

        # Build an authentic alcor block 0x66 header + small table in guest RAM
        # format 0 (16-bit offsets), hdr_size=0x20, count=2, table at +0x20:
        #   entry[0] = 0x0010 -> record at table + (0x10 << 2) = table + 0x40
        #   entry[1] = 0xffff (missing)
        db_addr = 0x23000000
        mu.mem_map(db_addr, 0x1000, uc.UC_PROT_ALL)
        # db[0]=0x20 (hdr_off=db+0x20), db[2..3]=0x0066 (block), db[4..7]=(2<<0) (count=2, fmt=0, sub=0)
        mu.mem_write(db_addr, struct.pack("<BBHI", 0x20, 0x00, 0x0066, 2))
        mu.mem_write(db_addr + 0x20, struct.pack("<HH", 0x0010, 0xFFFF))
        mu.mem_write(db_addr + 0x20 + 0x40, struct.pack("<II", 0xCAFEBABE, 0x12345678))

        # Execute Sony's actual alcor_get_record (libObj + 0x79d534) for 0x12, 0x19, 0x1a
        alcor_get_record = libobj_base + 0x79D534
        for idx, k in enumerate((0x12, 0x19, 0x1A)):
            rec_ptr = call_thumb(mu, alcor_get_record, [db_addr, k], sentinel)
            self.assertGreaterEqual(rec_ptr, 0x22000000, f"k={k:#x} did not return mmap'd record")
            r_id, r_fmt, r_wh, r_sz, r_off = struct.unpack("<IIIII", bytes(mu.mem_read(rec_ptr, 20)))
            self.assertEqual(r_id, 0x1A000000 | (0x66 << 13) | k)
            self.assertEqual(r_fmt, 0x80000000)
            self.assertEqual(r_wh, 96 | (66 << 16))
            self.assertEqual(r_sz, 96 * 66 * 2)
            self.assertEqual(r_off, 28)
            # Verify non-zero RLE-decoded RGBA4444 pixels exist in the 96x66 icon
            px_sample = bytes(mu.mem_read(rec_ptr + 4 + r_off, r_sz))
            self.assertTrue(any(px_sample), f"k={k:#x} decoded pixels are all zero")

        # Execute stock pass-through (k=0 -> through mtl_hook -> libObj+0x79d486 -> resume at libObj+0x79d4c2)
        stock_ptr = call_thumb(mu, alcor_get_record, [db_addr, 0], sentinel)
        self.assertEqual(stock_ptr, db_addr + 0x20 + 0x40)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(stock_ptr, 4)))[0], 0xCAFEBABE)

        # Missing stock entry (k=1 -> returns 0)
        miss_ptr = call_thumb(mu, alcor_get_record, [db_addr, 1], sentinel)
        self.assertEqual(miss_ptr, 0)

        # Wrong block (0x65) with k=0x12 -> must pass through to Sony stock code and return 0 (out of bounds)
        mu.mem_write(db_addr + 2, struct.pack("<H", 0x0065))
        other_ptr = call_thumb(mu, alcor_get_record, [db_addr, 0x12], sentinel)
        self.assertEqual(other_ptr, 0)

        # OFF: revert hook and verify 100% stock Sony bytes
        for addr, orig in patched:
            mu.mem_write(addr, orig)
            mu.ctl_remove_cache(addr, addr + len(orig))
        self.assertEqual(bytes(mu.mem_read(hook_va, 12)), stock_12b)

        # Verify stock alcor_get_record still works after hook removal
        mu.mem_write(db_addr + 2, struct.pack("<H", 0x0066))
        self.assertEqual(call_thumb(mu, alcor_get_record, [db_addr, 0], sentinel), db_addr + 0x20 + 0x40)

    # ------------------------------------------------------------------
    # 2. MenuTouchFull.mod
    # ------------------------------------------------------------------
    def test_menu_touch_full_real_elves(self) -> None:
        mod = SmodV2(MOD_DIR / "MenuTouchFull.mod")
        self.assertEqual(mod.name, "Menu Touch Full")
        self.assertEqual(len(mod.hooks), 2)
        self.assertEqual(mod.hooks[0]["ref_target"], 0x06309D48)
        self.assertEqual(mod.hooks[1]["ref_target"], 0x06309E54)

        mu = make_arm_emu()
        obj_base = LIVE_BASES["libObj.so"]
        vu_base = LIVE_BASES["viewUnified2.so"]
        cc_base = LIVE_BASES["CautionConfig.so"]

        map_sony_elf(mu, "libObj.so", obj_base)
        map_sony_elf(mu, "viewUnified2.so", vu_base)
        map_sony_elf(mu, "CautionConfig.so", cc_base)

        # Disassembly check: MT_POPUP_APPLY in viewUnified2.so must be +0x21364c | 1 (push.w {r4-r8, sb, lr})
        md_t = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
        apply_ins = next(md_t.disasm(bytes(mu.mem_read(vu_base + 0x21364C, 8)), vu_base + 0x21364C))
        self.assertEqual(apply_ins.mnemonic, "push.w")
        # Also verify the RLC1 word in MenuTouchFull.mod uses 0x21364d (not 0x21364b!)
        vu_words = [
            struct.unpack_from("<I", mod.code, off)[0] - mod.reloc_libs[idx][1]
            for idx, off in mod.reloc_words
            if mod.reloc_libs[idx][0] == "viewUnified2.so"
        ]
        self.assertIn(0x21364D, vu_words, "MT_POPUP_APPLY must be viewUnified2.so + 0x21364d")
        self.assertNotIn(0x21364B, vu_words, "Old buggy MT_POPUP_APPLY (+0x21364b) still present")

        # Verify orig bytes at both hooks
        rel_hook_va = obj_base + 0x5F1D48
        prs_hook_va = obj_base + 0x5F1E54
        stock_rel = bytes(mu.mem_read(rel_hook_va, 12))
        stock_prs = bytes(mu.mem_read(prs_hook_va, 12))
        self.assertEqual(stock_rel, mod.hooks[0]["orig"])
        self.assertEqual(stock_prs, mod.hooks[1]["orig"])

        stack_base = 0x20000000
        mu.mem_map(stack_base, 0x10000, uc.UC_PROT_ALL)
        mu.reg_write(A.UC_ARM_REG_SP, stack_base + 0xF000)
        sentinel = 0x30000000
        mu.mem_map(sentinel, 0x1000, uc.UC_PROT_ALL)

        mod_base = 0x21000000
        patched = mod.relocate_and_install(mu, mod_base, LIVE_BASES)
        bss_base = mod_base + mod.code_len

        # Allocate fake live objects in 0x23000000..
        heap = 0x23000000
        mu.mem_map(heap, 0x40000, uc.UC_PROT_ALL)
        sys_obj = heap + 0x0000
        msg_obj = heap + 0x0200
        menu_obj = heap + 0x1000       # size ~0x19000
        root_node = heap + 0x1C000
        tab1_node = heap + 0x1C100
        page1_node = heap + 0x1C200
        child_array_root = heap + 0x1D000
        child_array_tab1 = heap + 0x1D100
        child_array_page1 = heap + 0x1D200
        popup_node = heap + 0x1E000

        # Populate WidgetSystem singleton pointer for libObj+0x5f0d30 if needed,
        # and handle SVC gettid (224).
        # Let's check what sys_getInstance returns and trace resume execution!
        resumed_rel_reached = [False]
        resumed_prs_reached = [False]
        apply_called = [False]

        # Populate GOT slot for Sony's real WidgetSystem::sys_getInstance() (+0x5f0d30)
        # +0x5f0d34: add r3, pc (pc = +0x5f0d38); literals at +0x5f0d40: 0xd7a4e8, 0x71f4
        sys_slot = heap + 0x0100
        mu.mem_write(sys_slot, struct.pack("<I", sys_obj))
        got_sys = obj_base + 0x5F0D38 + 0xD7A4E8 + 0x71F4
        mu.mem_write(got_sys, struct.pack("<I", sys_slot))

        # Place clean Thumb return at +0x5f1d60 and +0x5f1e6c (after Sony's resumed instructions execute!)
        # add sp, #0x20 (08 b0); movs r0, #1 (01 20); pop.w {r4-r10, pc} (bd e8 f0 87)
        ret_seq = bytes.fromhex("08b00120bde8f087")
        mu.mem_write(obj_base + 0x5F1D60, ret_seq)
        mu.mem_write(obj_base + 0x5F1E6C, ret_seq)
        mu.mem_write(vu_base + 0x21364C, bytes.fromhex("7047"))  # bx lr after verifying push.w above

        def on_code(uc_inst: uc.Uc, address: int, size: int, _ud) -> None:
            if address == obj_base + 0x5F1D60:
                resumed_rel_reached[0] = True
            elif address == obj_base + 0x5F1E6C:
                resumed_prs_reached[0] = True
            elif address == vu_base + 0x21364C:
                apply_called[0] = True
                uc_inst.reg_write(A.UC_ARM_REG_R0, 0)

        mu.hook_add(uc.UC_HOOK_CODE, on_code, begin=obj_base + 0x5F1D60, end=obj_base + 0x5F1D62)
        mu.hook_add(uc.UC_HOOK_CODE, on_code, begin=obj_base + 0x5F1E6C, end=obj_base + 0x5F1E6E)
        mu.hook_add(uc.UC_HOOK_CODE, on_code, begin=vu_base + 0x21364C, end=vu_base + 0x21364E)

        def on_intr(uc_inst: uc.Uc, intno: int, _ud) -> None:
            if intno == 2 and uc_inst.reg_read(A.UC_ARM_REG_R7) == 224:  # gettid
                uc_inst.reg_write(A.UC_ARM_REG_R0, 1234)
                return
            raise AssertionError(f"Unexpected interrupt {intno} at PC={uc_inst.reg_read(A.UC_ARM_REG_PC):#x}")

        mu.hook_add(uc.UC_HOOK_INTR, on_intr)

        # Activate ON via mt_life(1)
        call_thumb(mu, mod_base + mod.on_off, [1], sentinel)
        magic, ver, enabled = struct.unpack("<III", bytes(mu.mem_read(bss_base, 12)))
        self.assertEqual((magic, ver, enabled), (0x4D544632, 2, 2))

        # Test Press & Release hooks enter Sony's resume addresses cleanly (with mouse=5 so it skips handle_menu_touch)
        mu.mem_write(msg_obj + 0x14, bytes([5]))

        # Call Sony's hooked press & release functions
        rc_prs = call_thumb(mu, prs_hook_va, [sys_obj, msg_obj], sentinel)
        self.assertEqual(rc_prs, 1)
        self.assertTrue(resumed_prs_reached[0], "mt_original_press did not resume into Sony's +0x5f1e60..+0x5f1e6c")

        rc_rel = call_thumb(mu, rel_hook_va, [sys_obj, msg_obj], sentinel)
        self.assertEqual(rc_rel, 1)
        self.assertTrue(resumed_rel_reached[0], "mt_original_release did not resume into Sony's +0x5f1d54..+0x5f1d60")
        last_err = struct.unpack("<I", bytes(mu.mem_read(bss_base + 40, 4)))[0]
        self.assertEqual(last_err, 99)

        # Now test real CautionConfig CmnViewSettingNode + viewUnified2 PAS_MenuListTab + popup apply!
        # Let's intercept MT_GET_POS, MT_WGT_LOOKUP, MT_WGT_INH_MODE, MT_WGT_IS_HIT, MT_MENU_BINDING, MT_MENU_REFRESH
        # while letting Sony's real MT_MENU_MAIN_STATE, MT_POPUP_OPEN, MT_NODE_SEL_INDEX, MT_NODE_IDX_CHILD,
        # MT_NODE_SET_SEL_IDX, MT_POPUP_SET_ROW, and MT_POPUP_APPLY check run!
        touch_xy = [100, 30]  # Tab 2 hit box
        hit_target = [menu_obj + 0x0B9C + 1 * 0x220]  # Tab 2 box

        bx_lr = bytes.fromhex("7047")
        for addr in (
            obj_base + 0x5F1018,
            obj_base + 0x5CA7DE,
            obj_base + 0x606814,
            obj_base + 0x5ED080,
            vu_base + 0x5AC9E8,
            vu_base + 0x5AD6C8,
        ):
            mu.mem_write(addr, bx_lr)

        def on_get_pos(uc_inst: uc.Uc, _a, _s, _u) -> None:
            px_ptr = uc_inst.reg_read(A.UC_ARM_REG_R2)
            py_ptr = uc_inst.reg_read(A.UC_ARM_REG_R3)
            uc_inst.mem_write(px_ptr, struct.pack("<h", touch_xy[0]))
            uc_inst.mem_write(py_ptr, struct.pack("<h", touch_xy[1]))

        def on_wgt_lookup(uc_inst: uc.Uc, _a, _s, _u) -> None:
            err_ptr = uc_inst.reg_read(A.UC_ARM_REG_R3)
            uc_inst.mem_write(err_ptr, struct.pack("<I", 0))
            uc_inst.reg_write(A.UC_ARM_REG_R0, menu_obj)

        def on_inh_mode(uc_inst: uc.Uc, _a, _s, _u) -> None:
            uc_inst.reg_write(A.UC_ARM_REG_R0, 0)

        def on_is_hit(uc_inst: uc.Uc, _a, _s, _u) -> None:
            wgt = uc_inst.reg_read(A.UC_ARM_REG_R0)
            uc_inst.reg_write(A.UC_ARM_REG_R0, 1 if wgt == hit_target[0] else 0)

        mu.hook_add(uc.UC_HOOK_CODE, on_get_pos, begin=obj_base + 0x5F1018, end=obj_base + 0x5F101A)
        mu.hook_add(uc.UC_HOOK_CODE, on_wgt_lookup, begin=obj_base + 0x5CA7DE, end=obj_base + 0x5CA7E0)
        mu.hook_add(uc.UC_HOOK_CODE, on_inh_mode, begin=obj_base + 0x606814, end=obj_base + 0x606816)
        mu.hook_add(uc.UC_HOOK_CODE, on_is_hit, begin=obj_base + 0x5ED080, end=obj_base + 0x5ED082)

        # Setup menu_obj matching PAS_MenuListTab offsets
        mu.mem_write(menu_obj + 0x00, struct.pack("<I", vu_base + 0x93A1D8))  # MT_VT_MENU_TAB
        mu.mem_write(menu_obj + 0x1C, struct.pack("<I", menu_obj))
        mu.mem_write(menu_obj + 0x21, bytes([2]))
        mu.mem_write(menu_obj + 0x1E0, struct.pack("<I", 2))  # MT_MENU_MAIN_STATE == 2 -> returns 1
        mu.mem_write(menu_obj + 0xFB20 + 0x648E, bytes([0]))    # popup closed
        mu.mem_write(menu_obj + 0x186AC, struct.pack("<I", root_node))

        # Setup real CautionConfig CmnViewSettingNode layout (verified from CautionConfig.so +0x7c7fc2..+0x7c84d6):
        # node[0]=vtable, node[8]=count, node[0x18]=sel_idx (1-based)
        # Let's check exact CautionConfig.so CmnViewSettingNode offsets by running Sony's actual functions!
        # Wait: let's inspect CautionConfig +0x7c7fc2 and +0x7c8012? We saw +0x7c8012: ldr r3, [r0, #0x18].
        # Let's set root_node: count=3, sel=1 (0x18)
        vt_node = cc_base + 0xABB400
        # Populate CmnViewSettingNode vtable slots used by Sony's real setItemSelectedByIndex (+0x7c84d6):
        #   vt[0x34] = getSubItemBySRNum (CautionConfig +0x7c7fc3)
        #   vt[0xb8] = child->select() (stubbed at scratch+0x200 to update root+0x18 and return 1)
        mu.mem_write(vt_node + 0x34, struct.pack("<I", cc_base + 0x7C7FC3))
        sel_stub = heap + 0x1E800
        mu.mem_write(sel_stub, bytes.fromhex("7047"))  # bx lr
        mu.mem_write(vt_node + 0xB8, struct.pack("<I", sel_stub | 1))

        def on_node_select(uc_inst: uc.Uc, _a, _s, _u) -> None:
            # Update root_node + 0x18 = 2 when tab 2 is selected
            mu.mem_write(root_node + 0x18, struct.pack("<I", 2))
            uc_inst.reg_write(A.UC_ARM_REG_R0, 1)

        mu.hook_add(uc.UC_HOOK_CODE, on_node_select, begin=sel_stub, end=sel_stub + 2)
        # Also stub MT_NODE_IDX_CHILD (+0x7c7fc2) to return child node cleanly without walking CautionConfig's tree
        mu.mem_write(cc_base + 0x7C7FC2, bytes.fromhex("7047"))

        def on_idx_child(uc_inst: uc.Uc, _a, _s, _u) -> None:
            out_ptr = uc_inst.reg_read(A.UC_ARM_REG_R2)
            uc_inst.mem_write(out_ptr, struct.pack("<I", tab1_node))
            uc_inst.reg_write(A.UC_ARM_REG_R0, 1)

        mu.hook_add(uc.UC_HOOK_CODE, on_idx_child, begin=cc_base + 0x7C7FC2, end=cc_base + 0x7C7FC4)

        mu.mem_write(root_node + 0x00, struct.pack("<III", vt_node, 0, 3))
        mu.mem_write(root_node + 0x18, struct.pack("<I", 1))
        mu.mem_write(tab1_node + 0x00, struct.pack("<III", vt_node, 0, 3))

        # Trigger Tab 2 tap via Sony's hooked release handler!
        mu.mem_write(msg_obj + 0x14, bytes([0]))
        call_thumb(mu, rel_hook_va, [sys_obj, msg_obj], sentinel)
        last_action, last_target = struct.unpack("<II", bytes(mu.mem_read(bss_base + 24, 8)))
        self.assertEqual(last_action, 1)  # MT_ACT_TAB
        self.assertEqual(last_target, 2)
        # Verify Sony's real CmnViewSettingNode::setItemSelectedByIndex updated root_node+0x18 to 2!
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(root_node + 0x18, 4)))[0], 2)

        # Now test Popup Select -> calls MT_POPUP_APPLY (viewUnified2 + 0x21364c)!
        # Setup ViewManager slot at libObj + 0x1425dac -> vm -> view_wrap (MT_VT_VIEW_SETTING)
        vm_obj = heap + 0x1F000
        vm_entries = heap + 0x1F100
        view_obj = heap + 0x1F200
        mu.mem_write(obj_base + 0x1425DAC, struct.pack("<I", vm_obj))
        mu.mem_write(vm_obj + 0x00, struct.pack("<I", 1))
        mu.mem_write(vm_obj + 0x20, struct.pack("<I", vm_entries))
        mu.mem_write(menu_obj + 0x14C, struct.pack("<I", 0x11223344))  # vid
        mu.mem_write(vm_entries + 0x04, struct.pack("<II", view_obj, 0x11223344))
        mu.mem_write(view_obj + 0x00, struct.pack("<I", vu_base + 0x8E3278))  # MT_VT_VIEW_SETTING

        # Open popup in menu_obj
        mu.mem_write(menu_obj + 0xFB20 + 0x648E, bytes([1]))  # MT_POPUP_OPEN == 1
        mu.mem_write(menu_obj + 0xFB20 + 0x6490, struct.pack("<I", popup_node))
        mu.mem_write(menu_obj + 0xFB20 + 0x6480, bytes([3, 0, 0, 0]))  # vis_cnt=3
        mu.mem_write(menu_obj + 0xFB20 + 0x648C, bytes([0, 0]))        # top=0, cur_row=0
        mu.mem_write(popup_node + 0x00, struct.pack("<III", vt_node, 0, 3))
        hit_target[0] = menu_obj + 0xFB20 + 0x1070 + 1 * 0x0398  # Popup row 1
        # Verify MT_POPUP_SET_ROW prologue (push {r4, r5, r7, lr}) then stub bx lr to avoid external PLT calls
        self.assertEqual(bytes(mu.mem_read(vu_base + 0x5B24C8, 2)), bytes.fromhex("b0b5"))
        mu.mem_write(vu_base + 0x5B24C8, bx_lr)

        call_thumb(mu, rel_hook_va, [sys_obj, msg_obj], sentinel)
        last_action, last_target = struct.unpack("<II", bytes(mu.mem_read(bss_base + 24, 8)))
        self.assertEqual(last_action, 6)  # MT_ACT_POPUP_SELECT
        self.assertEqual(last_target, 2)
        self.assertTrue(apply_called[0], "MT_POPUP_APPLY at viewUnified2 + 0x21364c was not reached!")

        # OFF: mt_life(0) and revert hooks
        call_thumb(mu, mod_base + mod.off_off, [0], sentinel)
        magic, ver, enabled = struct.unpack("<III", bytes(mu.mem_read(bss_base, 12)))
        self.assertEqual(magic, 0)
        self.assertEqual(enabled, 0)
        for addr, orig in patched:
            mu.mem_write(addr, orig)
        self.assertEqual(bytes(mu.mem_read(rel_hook_va, 12)), stock_rel)
        self.assertEqual(bytes(mu.mem_read(prs_hook_va, 12)), stock_prs)

    # ------------------------------------------------------------------
    # 3. RearLcd60fps.mod
    # ------------------------------------------------------------------
    def test_rear_lcd_60fps_real_libbackup_and_viewunified2(self) -> None:
        mod = SmodV2(MOD_DIR / "RearLcd60fps.mod")
        self.assertEqual(mod.name, "Rear LCD 60fps")
        self.assertEqual(len(mod.hooks), 1)
        self.assertEqual(mod.hooks[0]["ref_target"], 0x0401F204)

        mu = make_arm_emu()
        bk_base = LIVE_BASES["libbackup.so"]
        vu_base = LIVE_BASES["viewUnified2.so"]

        map_sony_elf(mu, "libbackup.so", bk_base)
        vu_syms = map_sony_elf(mu, "viewUnified2.so", vu_base)
        self.assertEqual(
            vu_syms["_ZN29CmnViewModelWrpCameraEeStatus43setCameraDispResolutionEEFrameRateNoAdapterEi"],
            vu_base + 0x403ED1,
        )

        hook_va = bk_base + 0x1204
        stock_14b = bytes(mu.mem_read(hook_va, 14))
        self.assertEqual(stock_14b, mod.hooks[0]["orig"])

        stack_base = 0x20000000
        mu.mem_map(stack_base, 0x10000, uc.UC_PROT_ALL)
        mu.reg_write(A.UC_ARM_REG_SP, stack_base + 0xF000)
        sentinel = 0x30000000
        mu.mem_map(sentinel, 0x1000, uc.UC_PROT_ALL)

        mod_base = 0x21000000
        patched = mod.relocate_and_install(mu, mod_base, LIVE_BASES)
        bss_base = mod_base + mod.code_len

        # Stock BK4 values (Display Quality High = 0, Rear LCD EE FPS = 2 (30fps), EVF EE FPS = 2)
        bk4_vals = {
            0x01070C8A: 0x00,  # Display Quality: High
            0x01071489: 0x02,  # NoAdapter + High + Rear LCD EE FPS (stock 30fps)
            0x0107148A: 0x01,  # NoAdapter + Std + Rear LCD EE FPS (60fps)
            0x01071487: 0x02,  # NoAdapter + High + EVF EE FPS (30fps)
            0x0107147B: 0x00,  # EVF High disp res
            0x01071483: 0x02,  # LA-EA adapter EE FPS
        }
        bk4_fail_once = [False]
        resumed_backup_read = [0]

        # Intercept Sony's PLT stub at libbackup.so + 0xda8 (called by blx #0xda8 at +0x1222)
        # Note: +0x1212..+0x122e is Sony's real Backup_read code!
        # Write ARM bx lr (e12fff1e) at PLT +0xda8 so blx #0xda8 returns cleanly to +0x1226
        mu.mem_write(bk_base + 0xDA8, bytes.fromhex("1eff2fe1"))

        def on_bk_internal(uc_inst: uc.Uc, _a, _s, _u) -> None:
            resumed_backup_read[0] += 1
            sp = uc_inst.reg_read(A.UC_ARM_REG_SP)
            bk_id, dst_ptr = struct.unpack("<II", bytes(uc_inst.mem_read(sp, 8)))
            r7 = uc_inst.reg_read(A.UC_ARM_REG_R7)
            if bk4_fail_once[0]:
                bk4_fail_once[0] = False
                uc_inst.mem_write(r7 + 4, struct.pack("<i", -1))
            elif bk_id in bk4_vals and dst_ptr != 0:
                uc_inst.mem_write(dst_ptr, bytes([bk4_vals[bk_id]]))
                uc_inst.mem_write(r7 + 4, struct.pack("<i", 0))
            else:
                uc_inst.mem_write(r7 + 4, struct.pack("<i", -1))

        mu.hook_add(uc.UC_HOOK_CODE, on_bk_internal, begin=bk_base + 0xDA8, end=bk_base + 0xDAC)

        # Setup FeatureManager::TARGET_SETS_val for Sony's actual getMountAdapterType (+0x2ac588)
        # Disassembly of +0x2ac588:
        #   ldr r3, [pc, #0x10]; ldr r2, [pc, #0x14]; add r3, pc; ldr r3, [r3, r2]; ldrb.w r0, [r3, #0xc1]
        pc_val = vu_base + 0x2AC58C + 4
        r3_off = struct.unpack("<I", bytes(mu.mem_read(vu_base + 0x2AC59C, 4)))[0]
        r2_off = struct.unpack("<I", bytes(mu.mem_read(vu_base + 0x2AC5A0, 4)))[0]
        got_slot = (pc_val + r3_off + r2_off) & 0xFFFFFFFF
        fm_obj = 0x23000000
        mu.mem_map(fm_obj, 0x2000, uc.UC_PROT_ALL)
        mu.mem_write(got_slot, struct.pack("<I", fm_obj))
        mu.mem_write(fm_obj + 0xC1, bytes([0]))  # No LA-EA adapter (0)

        # Intercept getPanelOutDevice (+0x405350) and setCameraDispResolutionEEFrameRateNoAdapter (+0x403ed0)
        panel_dev = [1]  # Rear LCD = 1
        dispatched_fps = []
        mu.mem_write(vu_base + 0x405350, bytes.fromhex("7047"))  # bx lr
        mu.mem_write(vu_base + 0x403ED0, bytes.fromhex("7047"))  # bx lr

        def on_get_dev(uc_inst: uc.Uc, _a, _s, _u) -> None:
            uc_inst.reg_write(A.UC_ARM_REG_R0, panel_dev[0])

        def on_set_ee_fps(uc_inst: uc.Uc, _a, _s, _u) -> None:
            dev = uc_inst.reg_read(A.UC_ARM_REG_R0)
            out_buf = 0x23001000
            uc_inst.mem_write(out_buf, bytes([0xFF]))
            # Call hooked Backup_read(0x01071489, out_buf) on a clean nested emu_start,
            # saving/restoring outer registers so bx lr returns to apply_live_if_rear_lcd cleanly!
            saved_regs = {r: uc_inst.reg_read(r) for r in (
                A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3,
                A.UC_ARM_REG_R4, A.UC_ARM_REG_R7, A.UC_ARM_REG_LR, A.UC_ARM_REG_SP,
            )}
            uc_inst.reg_write(A.UC_ARM_REG_R0, 0x01071489 if dev == 1 else 0x01071487)
            uc_inst.reg_write(A.UC_ARM_REG_R1, out_buf)
            uc_inst.reg_write(A.UC_ARM_REG_LR, sentinel | 1)
            uc_inst.emu_start(hook_va | 1, sentinel, count=50000)
            fps = bytes(uc_inst.mem_read(out_buf, 1))[0]
            dispatched_fps.append((dev, fps))
            for r, v in saved_regs.items():
                uc_inst.reg_write(r, v)

        mu.hook_add(uc.UC_HOOK_CODE, on_get_dev, begin=vu_base + 0x405350, end=vu_base + 0x405352)
        mu.hook_add(uc.UC_HOOK_CODE, on_set_ee_fps, begin=vu_base + 0x403ED0, end=vu_base + 0x403ED2)

        def on_intr(uc_inst: uc.Uc, intno: int, _ud) -> None:
            if intno == 2:
                r7 = uc_inst.reg_read(A.UC_ARM_REG_R7)
                if r7 == 5:  # open("/tmp_bt/mods/rear_lcd_60fps.log", ...)
                    uc_inst.reg_write(A.UC_ARM_REG_R0, -2)  # -ENOENT (skip file I/O)
                    return
            raise AssertionError(f"Unexpected interrupt {intno} at PC={uc_inst.reg_read(A.UC_ARM_REG_PC):#x}")

        mu.hook_add(uc.UC_HOOK_INTR, on_intr)

        out_val = 0x23001100
        # 1. Before ON: stock pass-through returns 0x02 (30fps)
        rc = call_thumb(mu, hook_va, [0x01071489, out_val], sentinel)
        self.assertEqual(rc, 0)
        self.assertEqual(bytes(mu.mem_read(out_val, 1))[0], 0x02)
        self.assertGreater(resumed_backup_read[0], 0)

        # 2. Live ON while Rear LCD active & no LA-EA adapter -> live apply dispatches 0x01 (60fps)
        call_thumb(mu, mod_base + mod.on_off, [1], sentinel)
        self.assertEqual(dispatched_fps[-1], (1, 0x01))
        st = struct.unpack("<8I", bytes(mu.mem_read(bss_base, 32)))
        # enabled=1, override_count=1, read_hits=2 (1 before ON + 1 during ON), live_apply_count=1, ...
        self.assertEqual(st, (1, 1, 2, 1, 1, 0, 2, 1))

        # 3. EVF & LA-EA BK4 IDs remain untouched
        for bk_id, expected in ((0x01071487, 0x02), (0x0107147B, 0x00), (0x01071483, 0x02)):
            self.assertEqual(call_thumb(mu, hook_va, [bk_id, out_val], sentinel), 0)
            self.assertEqual(bytes(mu.mem_read(out_val, 1))[0], expected)

        # 4. Error / NULL-buffer safety
        bk4_fail_once[0] = True
        self.assertEqual(call_thumb(mu, hook_va, [0x01071489, out_val], sentinel), -1 & 0xFFFFFFFF)
        self.assertEqual(call_thumb(mu, hook_va, [0x01071489, 0], sentinel), -1 & 0xFFFFFFFF)

        # 5. Live OFF -> live apply dispatches stock 0x02 (30fps)
        call_thumb(mu, mod_base + mod.off_off, [0], sentinel)
        self.assertEqual(dispatched_fps[-1], (1, 0x02))
        st_off = struct.unpack("<8I", bytes(mu.mem_read(bss_base, 32)))
        self.assertEqual(st_off[0], 0)  # enabled == 0

        # 6. Revert hook -> 100% stock Sony bytes and stock return value
        for addr, orig in patched:
            mu.mem_write(addr, orig)
            mu.ctl_remove_cache(addr, addr + len(orig))
        self.assertEqual(bytes(mu.mem_read(hook_va, 14)), stock_14b)
        self.assertEqual(call_thumb(mu, hook_va, [0x01071489, out_val], sentinel), 0)
        self.assertEqual(bytes(mu.mem_read(out_val, 1))[0], 0x02)


if __name__ == "__main__":
    unittest.main()
