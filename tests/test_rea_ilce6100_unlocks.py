"""Unicorn REA verification tests for ILCE-6100 FW 1.00 unlock mods.

Tests PictureProfileUnlock.mod and SilentShutterUnlock.mod against the real
Sony ILCE-6100 FW 1.00 ELF binaries in artifacts/a6100-dump/.
"""

from __future__ import annotations

import struct
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_INTR, UC_MODE_THUMB, Uc, arm_const

REPO_ROOT = Path(__file__).resolve().parents[1]
DUMP_DIR = REPO_ROOT / "artifacts" / "a6100-dump"
LIB_DIR = DUMP_DIR / "rootfs" / "lib"

PP_MOD_PATH = REPO_ROOT / "mods" / "ilce_6100" / "PictureProfileUnlock.mod"
SILENT_MOD_PATH = REPO_ROOT / "mods" / "ilce_6100" / "SilentShutterUnlock.mod"

VIEWUNIFIED2_PATH = LIB_DIR / "viewUnified2.so"
LIBOBJ_PATH = LIB_DIR / "libObj.so"
LIBSYSDEF_PATH = LIB_DIR / "libSysDef.so"

DUMP_AVAILABLE = (
    VIEWUNIFIED2_PATH.is_file()
    and LIBOBJ_PATH.is_file()
    and LIBSYSDEF_PATH.is_file()
)

MOD_CODE_BASE = 0x10000000
MOD_BSS_BASE = 0x10100000
STACK_TOP = 0x10200000
STOP_ADDR = 0x10300000

# Non-reference live bases (distinct from reference_layout_a6100.txt)
LIVE_VIEW2_BASE = 0x22000000
LIVE_LIBOBJ_BASE = 0x30000000
LIVE_LIBSYSDEF_BASE = 0x42000000


def align_up(val: int, align: int = 0x1000) -> int:
    return (val + align - 1) & ~(align - 1)


def align_down(val: int, align: int = 0x1000) -> int:
    return val & ~(align - 1)


def parse_smod_v2(blob: bytes) -> dict:
    magic, ver, flags, name_raw, code_sz, _fnv, bss_sz, on_off, off_off, n_hooks = (
        struct.unpack_from("<III32s6I", blob, 0)
    )
    assert magic == 0x444F4D53 and ver == 2, f"Invalid SMOD v2 header: {magic:#x} v{ver}"
    pos = 68
    hooks = []
    for _ in range(n_hooks):
        target, orig_len, fix_off, orig, tmpl = struct.unpack_from("<IBB2x16s16s", blob, pos)
        pos += 40
        hooks.append(
            {
                "target": target,
                "orig_len": orig_len,
                "fix_off": fix_off,
                "orig": orig[:orig_len],
                "tmpl": bytearray(tmpl[:orig_len]),
            }
        )
    code = bytearray(blob[pos : pos + code_sz])
    pos += code_sz
    libs = []
    relocs = []
    rlc_idx = blob.find(b"RLC1", pos)
    if rlc_idx != -1:
        _rmag, n_libs, n_words = struct.unpack_from("<4sHH", blob, rlc_idx)
        p = rlc_idx + 8
        for _ in range(n_libs):
            lo, hi, lname_raw = struct.unpack_from("<II24s", blob, p)
            p += 32
            libs.append((lo, hi, lname_raw.split(b"\x00", 1)[0].decode()))
        for i in range(n_words):
            entry = struct.unpack_from("<I", blob, p + i * 4)[0]
            relocs.append((entry >> 24, entry & 0xFFFFFF))
    return {
        "ver": ver,
        "flags": flags,
        "name": name_raw.split(b"\x00", 1)[0].decode(),
        "bss_sz": bss_sz,
        "on_off": on_off,
        "off_off": off_off,
        "hooks": hooks,
        "code": code,
        "libs": libs,
        "relocs": relocs,
    }


def apply_rlc1(mod: dict, live_bases: dict[str, int]) -> bytearray:
    code = bytearray(mod["code"])
    for lib_idx, word_off in mod["relocs"]:
        ref_lo, _ref_hi, lib_name = mod["libs"][lib_idx]
        delta = live_bases[lib_name] - ref_lo
        val = struct.unpack_from("<I", code, word_off)[0]
        struct.pack_into("<I", code, word_off, (val + delta) & 0xFFFFFFFF)
    return code


def install_hook(uc: Uc, mod: dict, hook_idx: int, live_bases: dict[str, int]) -> int:
    hook = mod["hooks"][hook_idx]
    ref_target = hook["target"]
    live_target = None
    for ref_lo, ref_hi, lib_name in mod["libs"]:
        if ref_lo <= ref_target < ref_hi:
            live_target = ref_target + (live_bases[lib_name] - ref_lo)
            break
    if live_target is None:
        raise AssertionError(f"Hook target {ref_target:#x} not in RLC1 libs")

    orig_len = hook["orig_len"]
    actual_orig = bytes(uc.mem_read(live_target, orig_len))
    if actual_orig != hook["orig"]:
        raise AssertionError(
            f"Orig mismatch at {live_target:#x}: got {actual_orig.hex()}, expected {hook['orig'].hex()}"
        )

    patched = bytearray(hook["tmpl"])
    fix_off = hook["fix_off"]
    hook_rel = struct.unpack_from("<I", patched, fix_off)[0]
    struct.pack_into("<I", patched, fix_off, (MOD_CODE_BASE + hook_rel) & 0xFFFFFFFF)
    uc.mem_write(live_target, bytes(patched))
    uc.ctl_remove_cache(live_target, live_target + orig_len)
    return live_target


def map_elf_segments(uc: Uc, elf_path: Path, base_addr: int, map_rw: bool = True) -> dict:
    raw = elf_path.read_bytes()
    mapped_ranges: list[tuple[int, int]] = []
    segs_info = []
    with elf_path.open("rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            vaddr = seg["p_vaddr"]
            offset = seg["p_offset"]
            filesz = seg["p_filesz"]
            memsz = seg["p_memsz"]
            flags = seg["p_flags"]
            is_write = (flags & 0x2) != 0
            if is_write and not map_rw:
                continue
            start = align_down(base_addr + vaddr)
            end = align_up(base_addr + vaddr + memsz)
            for m_start, m_end in mapped_ranges:
                if start < m_end and end > m_start:
                    start = max(start, m_end)
            if start < end:
                uc.mem_map(start, end - start)
                mapped_ranges.append((start, end))
            uc.mem_write(base_addr + vaddr, raw[offset : offset + filesz])
            if memsz > filesz:
                uc.mem_write(base_addr + vaddr + filesz, b"\x00" * (memsz - filesz))
            segs_info.append((vaddr, offset, filesz, memsz, flags))
    return {"raw": raw, "segments": segs_info}


@unittest.skipUnless(DUMP_AVAILABLE, "artifacts/a6100-dump/ is required for real-binary REA tests")
class TestPictureProfileUnlockREA(unittest.TestCase):
    FN_SET_PP_VALID = 0x413940
    FN_GET_PP_VALID = 0x413928
    GOT_ENTRY_VA = 0x9494D8  # (0x413940 + 8) + 0x531d60 + 0x3e30
    FLAG_BSS_VA = 0xB315F9

    def _setup_uc(self) -> tuple[Uc, dict, bytes]:
        mod = parse_smod_v2(PP_MOD_PATH.read_bytes())
        live_bases = {"viewUnified2.so": LIVE_VIEW2_BASE}
        code = apply_rlc1(mod, live_bases)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(MOD_CODE_BASE, 0x10000)
        uc.mem_map(MOD_BSS_BASE, 0x10000)
        uc.mem_map(STACK_TOP - 0x10000, 0x10000)
        uc.mem_map(STOP_ADDR, 0x1000)
        uc.mem_write(MOD_CODE_BASE, bytes(code))
        uc.mem_write(MOD_BSS_BASE, b"\x00" * mod["bss_sz"])

        elf_info = map_elf_segments(uc, VIEWUNIFIED2_PATH, LIVE_VIEW2_BASE, map_rw=True)
        # Simulate ld.so relocating GOT entry for s_pictureProfileValidInfo
        raw = elf_info["raw"]
        got_file_off = self.GOT_ENTRY_VA - 0x8B5000 + 0x8AD000
        unreloc = struct.unpack_from("<I", raw, got_file_off)[0]
        self.assertEqual(unreloc, self.FLAG_BSS_VA)
        uc.mem_write(
            LIVE_VIEW2_BASE + self.GOT_ENTRY_VA,
            struct.pack("<I", LIVE_VIEW2_BASE + unreloc),
        )

        def _on_intr(emu, intno, _data):
            if intno == 2:
                nr = emu.reg_read(arm_const.UC_ARM_REG_R7)
                if nr == 5:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 3)
                elif nr == 4:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, emu.reg_read(arm_const.UC_ARM_REG_R2))
                elif nr == 6:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 0)
                else:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 0xFFFFFFDA)

        uc.hook_add(UC_HOOK_INTR, _on_intr)
        return uc, mod, raw

    def _call(self, uc: Uc, addr_thumb: int, r0: int = 0) -> int:
        uc.reg_write(arm_const.UC_ARM_REG_R0, r0)
        uc.reg_write(arm_const.UC_ARM_REG_R9, MOD_BSS_BASE)
        uc.reg_write(arm_const.UC_ARM_REG_SP, STACK_TOP - 0x100)
        uc.reg_write(arm_const.UC_ARM_REG_LR, STOP_ADDR)
        uc.emu_start(addr_thumb | 1, STOP_ADDR, count=100000)
        val = uc.reg_read(arm_const.UC_ARM_REG_R0)
        return val - 0x100000000 if val >= 0x80000000 else val

    def test_sony_getter_setter_on_hook_off_cycle(self):
        uc, mod, raw = self._setup_uc()
        live_bases = {"viewUnified2.so": LIVE_VIEW2_BASE}

        # Verify Sony literals and orig bytes match viewUnified2.so
        self.assertEqual(
            raw[self.FN_SET_PP_VALID : self.FN_SET_PP_VALID + 12],
            mod["hooks"][0]["orig"],
        )
        w50, w54 = struct.unpack_from("<II", raw, self.FN_SET_PP_VALID + 0x10)
        self.assertEqual((w50, w54), (0x00531D60, 0x00003E30))

        # Before mod ON: Sony setter(0) -> getter() == 0
        self._call(uc, LIVE_VIEW2_BASE + self.FN_SET_PP_VALID, r0=0)
        self.assertEqual(self._call(uc, LIVE_VIEW2_BASE + self.FN_GET_PP_VALID), 0)

        # Install hook + pp_on()
        live_target = install_hook(uc, mod, 0, live_bases)
        self.assertEqual(self._call(uc, MOD_CODE_BASE + mod["on_off"]), 0)
        self.assertEqual(self._call(uc, LIVE_VIEW2_BASE + self.FN_GET_PP_VALID), 1)

        # Call Sony setPictureProfileValidInfo(0) through hook -> getter() MUST still return 1
        self._call(uc, LIVE_VIEW2_BASE + self.FN_SET_PP_VALID, r0=0)
        self.assertEqual(self._call(uc, LIVE_VIEW2_BASE + self.FN_GET_PP_VALID), 1)

        # pp_off() + restore orig bytes -> getter() returns 0 and stock setter works
        self.assertEqual(self._call(uc, MOD_CODE_BASE + mod["off_off"]), 0)
        uc.mem_write(live_target, mod["hooks"][0]["orig"])
        uc.ctl_remove_cache(live_target, live_target + mod["hooks"][0]["orig_len"])
        self.assertEqual(self._call(uc, LIVE_VIEW2_BASE + self.FN_GET_PP_VALID), 0)
        self._call(uc, LIVE_VIEW2_BASE + self.FN_SET_PP_VALID, r0=1)
        self.assertEqual(self._call(uc, LIVE_VIEW2_BASE + self.FN_GET_PP_VALID), 1)
        self._call(uc, LIVE_VIEW2_BASE + self.FN_SET_PP_VALID, r0=0)
        self.assertEqual(self._call(uc, LIVE_VIEW2_BASE + self.FN_GET_PP_VALID), 0)

    def test_fail_closed_on_wrong_literal(self):
        uc, mod, _raw = self._setup_uc()
        uc.mem_write(LIVE_VIEW2_BASE + self.FN_SET_PP_VALID + 0x10, struct.pack("<I", 0x12345678))
        self.assertEqual(self._call(uc, MOD_CODE_BASE + mod["on_off"]), -1)
        self.assertEqual(self._call(uc, LIVE_VIEW2_BASE + self.FN_GET_PP_VALID), 0)


@unittest.skipUnless(DUMP_AVAILABLE, "artifacts/a6100-dump/ is required for real-binary REA tests")
class TestSilentShutterUnlockREA(unittest.TestCase):
    EXCMGR_OFF = 0xC70C30
    STROBE_GATE_OFF = 0xABCDFE
    INH_TBL_VA = 0x208B8
    INH_TBL_FILE_OFF = 0x188B8
    INH_NUM_FEAT = 2190
    INH_WORDS_PER_FEAT = 160
    INH_TBL_LEN = INH_NUM_FEAT * INH_WORDS_PER_FEAT * 4
    OUT_BUF_ADDR = 0x10180000

    SILENT_FACTORS = [0x0A83, 0x0DE2, 0x114F, 0x1296, 0x13BB]
    FEAT_SILENT_SHUTTER = 0x0832
    SILENT_MODE_FACTORS = (
        list(range(0x094B, 0x0963))
        + list(range(0x0967, 0x0969))
        + list(range(0x0B1F, 0x0B4C))
        + [0x0B8B, 0x0B8D]
        + list(range(0x0CDB, 0x0CE2))
    )
    UNLOCK_RANGES = [
        (0x00B6, 0x00B6),
        (0x00B8, 0x00C4),
        (0x0180, 0x0182),
        (0x0184, 0x0187),
        (0x036D, 0x0376),
        (0x0379, 0x0379),
        (0x037B, 0x0387),
        (0x03E8, 0x03E9),
        (0x041B, 0x041F),
        (0x0509, 0x050A),
        (0x0769, 0x0769),
        (0x076B, 0x076B),
        (0x07A2, 0x07B7),
    ]
    UNLOCK_FEATS = [f for lo, hi in UNLOCK_RANGES for f in range(lo, hi + 1)]

    def _setup_uc(self) -> tuple[Uc, dict, bytes, bytes, list[tuple[int, int, int]]]:
        mod = parse_smod_v2(SILENT_MOD_PATH.read_bytes())
        live_bases = {
            "libObj.so": LIVE_LIBOBJ_BASE,
            "libSysDef.so": LIVE_LIBSYSDEF_BASE,
        }
        code = apply_rlc1(mod, live_bases)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(MOD_CODE_BASE, 0x10000)
        uc.mem_map(MOD_BSS_BASE, 0x10000)
        uc.mem_map(self.OUT_BUF_ADDR, 0x1000)
        uc.mem_map(STACK_TOP - 0x10000, 0x10000)
        uc.mem_map(STOP_ADDR, 0x1000)
        uc.mem_write(MOD_CODE_BASE, bytes(code))
        uc.mem_write(MOD_BSS_BASE, b"\x00" * mod["bss_sz"])

        libobj_info = map_elf_segments(uc, LIBOBJ_PATH, LIVE_LIBOBJ_BASE, map_rw=False)
        libsysdef_info = map_elf_segments(uc, LIBSYSDEF_PATH, LIVE_LIBSYSDEF_BASE, map_rw=True)

        mprotect_calls: list[tuple[int, int, int]] = []

        def _on_intr(emu, intno, _data):
            if intno == 2:
                nr = emu.reg_read(arm_const.UC_ARM_REG_R7)
                if nr == 5:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 3)
                elif nr == 4:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, emu.reg_read(arm_const.UC_ARM_REG_R2))
                elif nr == 6:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 0)
                elif nr == 125:  # mprotect
                    addr = emu.reg_read(arm_const.UC_ARM_REG_R0)
                    sz = emu.reg_read(arm_const.UC_ARM_REG_R1)
                    prot = emu.reg_read(arm_const.UC_ARM_REG_R2)
                    mprotect_calls.append((addr, sz, prot))
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 0)
                elif nr == 0x0F0002:  # cacheflush
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 0)
                else:
                    emu.reg_write(arm_const.UC_ARM_REG_R0, 0xFFFFFFDA)

        uc.hook_add(UC_HOOK_INTR, _on_intr)
        return uc, mod, libobj_info["raw"], libsysdef_info["raw"], mprotect_calls

    def _call0(self, uc: Uc, addr_thumb: int) -> int:
        uc.reg_write(arm_const.UC_ARM_REG_R9, MOD_BSS_BASE)
        uc.reg_write(arm_const.UC_ARM_REG_SP, STACK_TOP - 0x100)
        uc.reg_write(arm_const.UC_ARM_REG_LR, STOP_ADDR)
        uc.emu_start(addr_thumb | 1, STOP_ADDR, count=500000)
        val = uc.reg_read(arm_const.UC_ARM_REG_R0)
        return val - 0x100000000 if val >= 0x80000000 else val

    def _call_excmgr(
        self,
        uc: Uc,
        src_param: int,
        src_val: int,
        dst_param: int,
        dst_val: int,
        out_buf: int = OUT_BUF_ADDR,
    ) -> int:
        sp = STACK_TOP - 0x100
        uc.mem_write(sp, struct.pack("<II", dst_val, out_buf))
        uc.reg_write(arm_const.UC_ARM_REG_R0, 0x12345678)
        uc.reg_write(arm_const.UC_ARM_REG_R1, src_param)
        uc.reg_write(arm_const.UC_ARM_REG_R2, src_val)
        uc.reg_write(arm_const.UC_ARM_REG_R3, dst_param)
        uc.reg_write(arm_const.UC_ARM_REG_R9, MOD_BSS_BASE)
        uc.reg_write(arm_const.UC_ARM_REG_SP, sp)
        uc.reg_write(arm_const.UC_ARM_REG_LR, STOP_ADDR)
        uc.emu_start((LIVE_LIBOBJ_BASE + self.EXCMGR_OFF) | 1, STOP_ADDR, count=200000)
        return uc.reg_read(arm_const.UC_ARM_REG_R0)

    def test_on_excmgr_trampoline_inh_strobe_and_off_restore(self):
        uc, mod, libobj_raw, libsysdef_raw, mprotect_calls = self._setup_uc()
        live_bases = {
            "libObj.so": LIVE_LIBOBJ_BASE,
            "libSysDef.so": LIVE_LIBSYSDEF_BASE,
        }

        # Verify Sony binary bytes match hook + strobe gate expectations
        self.assertEqual(
            libobj_raw[self.EXCMGR_OFF : self.EXCMGR_OFF + 12],
            mod["hooks"][0]["orig"],
        )
        stock_gate_bytes = libobj_raw[self.STROBE_GATE_OFF - 6 : self.STROBE_GATE_OFF + 14]
        self.assertEqual(struct.unpack_from("<H", libobj_raw, self.STROBE_GATE_OFF)[0], 0xD003)

        stock_inh = libsysdef_raw[self.INH_TBL_FILE_OFF : self.INH_TBL_FILE_OFF + self.INH_TBL_LEN]
        self.assertEqual(len(stock_inh), self.INH_TBL_LEN)

        # Install ExcMgr hook & verify stock ExcMgr returns 0x3a before silent_on()
        live_hook_target = install_hook(uc, mod, 0, live_bases)
        self.assertEqual(self._call_excmgr(uc, 0x9983, 0x451, 0x95CE, 0x11D), 0x3A)
        self.assertEqual(self._call_excmgr(uc, 0x9983, 0x451, 0x9673, 0x1AE), 0x3A)

        # Run silent_on()
        self.assertEqual(self._call0(uc, MOD_CODE_BASE + mod["on_off"]), 0)

        # Verify strobe gate patched to b.n (0xe00a) and mprotect called
        self.assertEqual(
            struct.unpack_from("<H", uc.mem_read(LIVE_LIBOBJ_BASE + self.STROBE_GATE_OFF, 2), 0)[0],
            0xE00A,
        )
        self.assertGreaterEqual(len(mprotect_calls), 2)

        # Verify DefInh::sm_refTbl bits cleared (381 silent + 80 mode = 461)
        patched_inh = bytes(uc.mem_read(LIVE_LIBSYSDEF_BASE + self.INH_TBL_VA, self.INH_TBL_LEN))
        for feat in self.UNLOCK_FEATS:
            for fac in self.SILENT_FACTORS:
                w = struct.unpack_from("<I", patched_inh, (feat * 160 + (fac >> 5)) * 4)[0]
                self.assertEqual((w >> (fac & 31)) & 1, 0)
        for fac in self.SILENT_MODE_FACTORS:
            w = struct.unpack_from(
                "<I", patched_inh, (self.FEAT_SILENT_SHUTTER * 160 + (fac >> 5)) * 4
            )[0]
            self.assertEqual((w >> (fac & 31)) & 1, 0)

        # Verify bypassed Silent Shutter pairs return 0
        for dst_p, dst_v in [(0x95CE, 0x11D), (0x9673, 0x1AE), (0x9A53, 1), (0x95CB, 1), (0x9811, 1), (0x956E, 1)]:
            self.assertEqual(self._call_excmgr(uc, 0x9983, 0x451, dst_p, dst_v), 0)

        # Verify non-bypassed pair falls through trampoline into real Sony libObj.so code -> 0x3b
        self.assertEqual(self._call_excmgr(uc, 0x95CB, 0x113, 0xC045, 0xC8A), 0x3B)

        # Run silent_off() + restore 12-byte hook
        self.assertEqual(self._call0(uc, MOD_CODE_BASE + mod["off_off"]), 0)
        uc.mem_write(live_hook_target, mod["hooks"][0]["orig"])
        uc.ctl_remove_cache(live_hook_target, live_hook_target + mod["hooks"][0]["orig_len"])

        # Verify 100% restoration of DefInh::sm_refTbl and strobe gate
        restored_inh = bytes(uc.mem_read(LIVE_LIBSYSDEF_BASE + self.INH_TBL_VA, self.INH_TBL_LEN))
        self.assertEqual(restored_inh, stock_inh)
        self.assertEqual(
            bytes(uc.mem_read(LIVE_LIBOBJ_BASE + self.STROBE_GATE_OFF - 6, 20)),
            stock_gate_bytes,
        )

        # Verify stock Sony ExcMgr behavior restored (returns 0x3a again)
        self.assertEqual(self._call_excmgr(uc, 0x9983, 0x451, 0x95CE, 0x11D), 0x3A)
        self.assertEqual(self._call_excmgr(uc, 0x9983, 0x451, 0x9673, 0x1AE), 0x3A)

    def test_fail_closed_on_wrong_strobe_gate_context(self):
        uc, mod, _libobj_raw, _libsysdef_raw, _mprotect_calls = self._setup_uc()
        # Corrupt one context instruction before strobe gate
        uc.mem_write(LIVE_LIBOBJ_BASE + self.STROBE_GATE_OFF - 6, b"\x00\xbf")
        self.assertEqual(self._call0(uc, MOD_CODE_BASE + mod["on_off"]), 0)
        # Gate byte must remain untouched (0xd003) and gate_code in BSS must be 'x'
        self.assertEqual(
            struct.unpack_from("<H", uc.mem_read(LIVE_LIBOBJ_BASE + self.STROBE_GATE_OFF, 2), 0)[0],
            0xD003,
        )
        bss_addr = MOD_CODE_BASE + len(mod["code"])
        gate_code = struct.unpack_from("<I", uc.mem_read(bss_addr + 84, 4), 0)[0]
        self.assertEqual(gate_code, ord("x"))


if __name__ == "__main__":
    unittest.main()
