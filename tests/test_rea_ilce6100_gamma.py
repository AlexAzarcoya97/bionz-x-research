"""Cortex-A5 Thumb Unicorn REA tests for ILCE-6100 FW 1.00 gamma mods.

Tests ``mods/ilce_6100/SLog3Ext.mod`` and ``mods/ilce_6100/Arrivederci.mod`` against
the real Sony ILCE-6100 FW 1.00 ``artifacts/a6100-dump/av-cam.bin`` image in Unicorn:
1. Firmware structure & xref verification: ORIL header, curve table (0x6458443C)
   via GOT offset 0x6218, slot 63 (PA 0x04584538) -> EC record 31 (VA 0x63E536BC,
   PA 0x03E536BC), Sony's curve metadata reader (0x63BB7A80), and Sony's three-stage
   EC evaluator (0x63BB8214, EC_FLAGS 0x644AD86B).
2. SLog3Ext.mod: SMOD v2 header, sl_on/sl_off lifecycle execution, knots 0..87 and
   96..104 untouched, knots 88..95 = [816..882] << 6, idempotent ON/OFF, fail-closed
   guards (ORIL header, slot 63, FNV-1a record, top_moved, /dev/mem open), write-fault
   rollback (rb=stock / rb=fail), partial ON recovery by OFF, and Sony EC_3STAGE
   equivalence for q=0..1023 (wide=0).
3. Arrivederci.mod: SMOD v2 header, arri_life(1)/arri_life(0) lifecycle execution,
   knots 0..95 = GAMMA_ARRI and exponents 96..104 untouched, idempotent ON/OFF,
   GAMMA_LEGACY recognition in both directions, fail-closed guards (foreign content
   'x', /dev/mem open 'o', mmap2 'm', write verify 'v'), 100% stock restoration on
   OFF, and Sony EC_3STAGE evaluation on ON vs OFF.
"""
from __future__ import annotations

import hashlib
import re
import struct
import unittest
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

from project_paths import PROJECT_ROOT
from src.a6400.mod_manager.smod import parse_smod

AVCAM_PATH = PROJECT_ROOT / "artifacts/a6100-dump/av-cam.bin"
AVCAM_SHA = "58b2118db858f3eb1594ae6cef3f628b7fa3cc6db9173b094565535d48e6ff9e"

SLOG_MOD_PATH = PROJECT_ROOT / "mods/ilce_6100/SLog3Ext.mod"
SLOG_MOD_SHA = "36565babf502de5a94a582463678bad756caf2d97340023e39825250b9aa281c"

ARRI_MOD_PATH = PROJECT_ROOT / "mods/ilce_6100/Arrivederci.mod"
ARRI_MOD_SHA = "7c2a3a84d4fff7987f20dfba98d133f3f224544c046d6d933328beb5ee9e9f64"
ARRI_DATA_H = PROJECT_ROOT / "mods/arri_isp/arrivederci/arrivederci_data.h"

B = 0x635C6000
VA2PA = 0x60000000
PA_BASE = 0x035C6000
ORIL_DATA_VA = 0x644F1000
ORIL_DATA_SZ = 0x000D0798

GOT_BASE = 0x645C1798
CURVE_TABLE_VA = 0x6458443C
SLOT63_VA = 0x64584538
SLOT63_PA = 0x04584538
REC31_VA = 0x63E536BC
REC31_PA = 0x03E536BC

CURVE_META_READER = 0x63BB7A80
EC_3STAGE = 0x63BB8214
EC_FLAGS = 0x644AD86B

MOD_BASE = 0x40AB3000
STOP = 0x3F000000
STACK = 0x20000000
WREC = 0x21000000
SCRATCH = 0x22000000

STOCK_CODES_88_95 = [803] * 8
EXT_CODES_88_95 = [816, 828, 839, 849, 858, 867, 874, 882]

_IMG_CACHE: dict[str, bytes] = {}


def _load_avcam() -> bytes:
    if "img" not in _IMG_CACHE:
        if not AVCAM_PATH.is_file():
            raise unittest.SkipTest("artifacts/a6100-dump/av-cam.bin not present")
        img = AVCAM_PATH.read_bytes()
        if hashlib.sha256(img).hexdigest() != AVCAM_SHA:
            raise AssertionError("artifacts/a6100-dump/av-cam.bin SHA-256 mismatch")
        _IMG_CACHE["img"] = img
    return _IMG_CACHE["img"]


def _parse_arri_gamma_arrays() -> tuple[list[int], list[int], list[int]]:
    hdr = ARRI_DATA_H.read_text()

    def _extract(name: str) -> list[int]:
        m = re.search(rf"{name}\[96\]\s*=\s*\{{([^}}]+)\}}", hdr)
        assert m is not None, f"{name} not found in {ARRI_DATA_H}"
        return [int(x, 0) for x in m.group(1).split(",")]

    return _extract("GAMMA_STOCK"), _extract("GAMMA_ARRI"), _extract("GAMMA_LEGACY")


def _mod_parts(blob: bytes) -> tuple[bytes, int, int, int, int]:
    magic, ver, flags, _name, code_sz, _fnv, bss, on_off, off_off, hooks = struct.unpack_from(
        "<III32s6I", blob, 0
    )
    assert magic == 0x444F4D53 and ver == 2 and hooks == 0
    return blob[68 : 68 + code_sz], bss, on_off, off_off, flags


def _positions(exps: list[int] | tuple[int, ...]) -> list[int]:
    out: list[int] = []
    start = 0
    for e, end in zip(exps, (32, 64, 128, 256, 512, 1024, 2048, 4096, 8192)):
        n = 1 << e
        out += [start + (end - start) // n * (i + 1) for i in range(n)]
        start = end
    out[-1] = min(out[-1], 8191)
    return out


class A6100Machine:
    """Unicorn Cortex-A5 Thumb harness mapping real ILCE-6100 av-cam.bin and /dev/mem."""

    def __init__(self, blob: bytes, image: bytes, log_path: str) -> None:
        self.code, self.bss, self.on_off, self.off_off, _ = _mod_parts(blob)
        self.image_len = len(image)
        self.log_path = log_path
        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.img_size = (len(image) + 0xFFF) & ~0xFFF
        mu.mem_map(B, self.img_size)
        mu.mem_write(B, image)
        mu.mem_map(MOD_BASE, (len(self.code) + self.bss + 0x1FFF) & ~0xFFF)
        mu.mem_write(MOD_BASE, self.code)
        mu.mem_map(STOP, 0x1000)
        mu.mem_map(STACK, 0x100000)
        mu.mem_map(WREC, 0x2000)
        mu.mem_map(SCRATCH, 0x1000)

        self.log = b""
        self.fds: dict[int, str] = {}
        self.next_fd = 3
        self.opened: list[tuple[str, int]] = []
        self.mapped: list[tuple[int, int]] = []
        self.deny: set[str] = set()
        self.fail_mmap = False
        self.stuck: dict[int, int] = {}
        self.freeze_after_first_write: set[int] = set()
        self._frozen: dict[int, int] = {}
        self._pending: list[tuple[int, int]] = []
        mu.hook_add(uc.UC_HOOK_INTR, self._svc)

    def inject_write_faults(self, start_idx: int = 0, end_idx: int = 96) -> None:
        lo, hi = REC31_VA + start_idx * 4, REC31_VA + end_idx * 4 - 1
        self.mu.hook_add(uc.UC_HOOK_MEM_WRITE, self._on_write, begin=lo, end=hi)
        self.mu.hook_add(uc.UC_HOOK_CODE, self._revert)

    def _on_write(self, _mu, _access, address, _size, value, _ud) -> None:
        if address in self.stuck:
            self._pending.append((address, self.stuck[address]))
        elif address in self.freeze_after_first_write:
            if address in self._frozen:
                self._pending.append((address, self._frozen[address]))
            else:
                self._frozen[address] = value & 0xFFFFFFFF

    def _revert(self, mu, _address, _size, _ud) -> None:
        while self._pending:
            addr, val = self._pending.pop()
            mu.mem_write(addr, struct.pack("<I", val))

    def _svc(self, mu, _intno, _ud) -> None:
        nr = mu.reg_read(A.UC_ARM_REG_R7)
        a = [
            mu.reg_read(r)
            for r in (
                A.UC_ARM_REG_R0,
                A.UC_ARM_REG_R1,
                A.UC_ARM_REG_R2,
                A.UC_ARM_REG_R3,
                A.UC_ARM_REG_R4,
                A.UC_ARM_REG_R5,
            )
        ]
        ret = 0
        if nr == 5:  # open
            path = bytes(mu.mem_read(a[0], 80)).split(b"\0")[0].decode()
            self.opened.append((path, a[1]))
            if path in self.deny:
                ret = -13
            elif path in ("/dev/mem", self.log_path):
                ret = self.next_fd
                self.fds[ret] = path
                self.next_fd += 1
            else:
                ret = -2
        elif nr == 4:  # write
            if self.fds.get(a[0]) == self.log_path:
                self.log += bytes(mu.mem_read(a[1], a[2]))
            ret = a[2]
        elif nr == 6:  # close
            self.fds.pop(a[0], None)
        elif nr == 192:  # mmap2
            assert self.fds.get(a[4]) == "/dev/mem", "mmap2 on non-/dev/mem fd"
            pa = a[5] << 12
            self.mapped.append((pa, a[2]))
            if self.fail_mmap:
                ret = -12
            else:
                va = pa + VA2PA
                ret = va if B <= va < B + self.img_size else -22
        elif nr == 91:  # munmap
            ret = 0
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(A.UC_ARM_REG_R0, ret & 0xFFFFFFFF)

    def _call(self, off: int, arg0: int) -> str:
        before = len(self.log)
        mu = self.mu
        mu.reg_write(A.UC_ARM_REG_R0, arg0)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start((MOD_BASE + (off & ~1)) | 1, STOP, count=2_000_000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        return self.log[before:].decode()

    def on(self, arg0: int = 1) -> str:
        return self._call(self.on_off, arg0)

    def off(self, arg0: int = 0) -> str:
        return self._call(self.off_off, arg0)

    def image(self) -> bytes:
        return bytes(self.mu.mem_read(B, self.image_len))

    def record(self) -> list[int]:
        return list(struct.unpack("<105I", self.mu.mem_read(REC31_VA, 420)))

    def sony_curve_meta(self, rec_idx: int = 31, sub_idx: int = 1) -> tuple[int, int, int, int]:
        """Run Sony's av-cam.bin curve table metadata reader (0x63BB7A80)."""
        mu = self.mu
        mu.mem_write(SCRATCH, b"\x00" * 8)
        mu.reg_write(A.UC_ARM_REG_R0, rec_idx)
        mu.reg_write(A.UC_ARM_REG_R1, sub_idx)
        mu.reg_write(A.UC_ARM_REG_R2, SCRATCH)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(CURVE_META_READER | 1, STOP, count=5000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        return struct.unpack("<4H", mu.mem_read(SCRATCH, 8))

    def sony_ec(self, q: int, wide: int = 0) -> int:
        """Run Sony's three-stage EC evaluator (0x63BB8214) on record 31 in memory."""
        rec = self.record()
        codes, pos = [w >> 6 for w in rec[:96]], _positions(rec[96:])
        work = bytearray(0x800)
        struct.pack_into("<96I", work, 0, *codes)
        struct.pack_into("<96I", work, 0x330, *pos)
        mid = [round(i * 13312 / 27) for i in range(28)]
        struct.pack_into("<28H", work, 0x64E, *mid)
        struct.pack_into("<28H", work, 0x686, *mid)
        struct.pack_into("<H", work, 0x6BE, q)
        work[0x6DB] = 1
        mu = self.mu
        saved = bytes(mu.mem_read(EC_FLAGS, 2))
        mu.mem_write(EC_FLAGS, bytes((0, wide)))
        mu.mem_write(WREC, bytes(work))
        mu.reg_write(A.UC_ARM_REG_R0, WREC)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(EC_3STAGE | 1, STOP, count=5000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        mu.mem_write(EC_FLAGS, saved)
        return struct.unpack("<H", mu.mem_read(WREC + 0x6C0, 2))[0]


class TestIlce6100FirmwareXrefs(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.img = _load_avcam()

    def test_oril_header_got_slot63_and_rec31(self) -> None:
        magic0, magic1, ver = struct.unpack_from("<3I", self.img, 0)
        self.assertEqual((magic0, magic1, ver), (0xEA00000A, 0x4C49524F, 4))
        data_va, data_sz = struct.unpack_from("<2I", self.img, 0xB8)
        self.assertEqual((data_va, data_sz), (ORIL_DATA_VA, ORIL_DATA_SZ))

        got_entry = struct.unpack_from("<I", self.img, (GOT_BASE + 0x6218) - B)[0]
        self.assertEqual(got_entry, CURVE_TABLE_VA)

        slot63 = struct.unpack_from("<I", self.img, SLOT63_VA - B)[0]
        self.assertEqual(slot63, REC31_VA)

        rec = struct.unpack_from("<105I", self.img, REC31_VA - B)
        self.assertEqual([w >> 6 for w in rec[88:96]], STOCK_CODES_88_95)
        self.assertEqual(rec[96:105], (3, 3, 4, 4, 3, 3, 3, 4, 3))
        self.assertTrue(all((w & 63) == 0 for w in rec[:96]))

    def test_sony_curve_meta_reader_and_ec_evaluator(self) -> None:
        m = A6100Machine(SLOG_MOD_PATH.read_bytes(), self.img, "/tmp_bt/mods/slog3_ext.log")
        meta = m.sony_curve_meta(31, 1)
        expected_meta = struct.unpack_from("<4I", self.img, REC31_VA - B + 0x1A4)
        self.assertEqual(meta, expected_meta)
        self.assertEqual(m.sony_ec(800, wide=0), 798)
        self.assertEqual(m.sony_ec(800, wide=1), 408)


class TestIlce6100SLog3Ext(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.img = _load_avcam()
        cls.blob = SLOG_MOD_PATH.read_bytes()

    def test_smod_header(self) -> None:
        self.assertEqual(hashlib.sha256(self.blob).hexdigest(), SLOG_MOD_SHA)
        info = parse_smod(self.blob, SLOG_MOD_PATH.name)
        self.assertEqual((info.version, info.name, info.hook_count), (2, "S-Log3 Ext", 0))
        self.assertFalse(info.has_reloc)
        self.assertTrue(info.lifecycle)
        self.assertEqual(info.bss_size, 16)

    def test_on_off_and_idempotency(self) -> None:
        m = A6100Machine(self.blob, self.img, "/tmp_bt/mods/slog3_ext.log")
        log_on = m.on(1)
        self.assertIn("SL3X_ON rsn=1", log_on)
        self.assertIn(" st=ok w=00000008 ", log_on)

        rec = m.record()
        self.assertEqual([w >> 6 for w in rec[88:96]], EXT_CODES_88_95)
        self.assertTrue(all((w & 63) == 0 for w in rec[88:96]))
        codes = [w >> 6 for w in rec[:96]]
        self.assertEqual(codes, sorted(codes))

        changed = [i for i, (x, y) in enumerate(zip(self.img, m.image())) if x != y]
        self.assertTrue(changed)
        self.assertTrue(all(REC31_VA - B + 88 * 4 <= i < REC31_VA - B + 96 * 4 for i in changed))

        self.assertIn(" st=ok w=00000000 ", m.on(1))
        self.assertIn(" st=ok w=00000008 ", m.off(0))
        self.assertEqual(m.image(), self.img)
        self.assertIn(" st=ok w=00000000 ", m.off(0))

    def test_fail_closed_guards(self) -> None:
        cases = {
            "oril_hdr": (0xB8, struct.pack("<I", 0x644D3380)),
            "slot": (SLOT63_VA - B, struct.pack("<I", REC31_VA + 4)),
            "record": (REC31_VA - B + 40 * 4, struct.pack("<I", 500 << 6)),
            "top_moved": (REC31_VA - B + 90 * 4, struct.pack("<I", 820 << 6)),
        }
        for err, (off, val) in cases.items():
            with self.subTest(err=err):
                img = bytearray(self.img)
                img[off : off + 4] = val
                m = A6100Machine(self.blob, bytes(img), "/tmp_bt/mods/slog3_ext.log")
                self.assertIn(f"err={err}", m.on(1))
                self.assertEqual(m.image(), bytes(img))
                self.assertIn(f"err={err}", m.off(0))
                self.assertEqual(m.image(), bytes(img))

    def test_open_fail_and_write_fault_rollback(self) -> None:
        m_open = A6100Machine(self.blob, self.img, "/tmp_bt/mods/slog3_ext.log")
        m_open.deny.add("/dev/mem")
        self.assertIn(" err=open", m_open.on(1))
        self.assertEqual(m_open.mapped, [])
        self.assertEqual(m_open.image(), self.img)

        m_rb_ok = A6100Machine(self.blob, self.img, "/tmp_bt/mods/slog3_ext.log")
        m_rb_ok.inject_write_faults(88, 96)
        m_rb_ok.stuck[REC31_VA + 92 * 4] = 803 << 6
        self.assertIn(" st=write_err rb=stock ", m_rb_ok.on(1))
        self.assertEqual(m_rb_ok.image(), self.img)

        m_rb_fail = A6100Machine(self.blob, self.img, "/tmp_bt/mods/slog3_ext.log")
        m_rb_fail.inject_write_faults(88, 96)
        m_rb_fail.stuck[REC31_VA + 92 * 4] = 803 << 6
        m_rb_fail.freeze_after_first_write.add(REC31_VA + 93 * 4)
        self.assertIn(" st=write_err rb=fail ", m_rb_fail.on(1))
        self.assertEqual(m_rb_fail.record()[93] >> 6, EXT_CODES_88_95[5])

    def test_partial_on_and_sony_ec_evaluator(self) -> None:
        img = bytearray(self.img)
        for i in range(88, 92):
            struct.pack_into("<I", img, REC31_VA - B + i * 4, EXT_CODES_88_95[i - 88] << 6)
        m_part = A6100Machine(self.blob, bytes(img), "/tmp_bt/mods/slog3_ext.log")
        self.assertIn("err=top_moved", m_part.on(1))
        self.assertIn(" st=ok w=00000008 ", m_part.off(0))
        self.assertEqual(m_part.image(), self.img)

        m = A6100Machine(self.blob, self.img, "/tmp_bt/mods/slog3_ext.log")
        stock = [m.sony_ec(q, wide=0) for q in range(1024)]
        m.on(1)
        self.assertEqual([m.sony_ec(q, wide=0) for q in range(1024)], stock)
        m.off(0)
        self.assertEqual([m.sony_ec(q, wide=0) for q in range(1024)], stock)

    def test_syscalls_and_pages(self) -> None:
        m = A6100Machine(self.blob, self.img, "/tmp_bt/mods/slog3_ext.log")
        m.on(1)
        m.off(0)
        self.assertEqual({p for p, _f in m.opened}, {"/dev/mem", "/tmp_bt/mods/slog3_ext.log"})
        pages = {pa for pa, _prot in m.mapped}
        self.assertEqual(pages, {PA_BASE, SLOT63_PA & ~0xFFF, REC31_PA & ~0xFFF})


class TestIlce6100Arrivederci(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.img = _load_avcam()
        cls.blob = ARRI_MOD_PATH.read_bytes()
        cls.g_stock, cls.g_arri, cls.g_legacy = _parse_arri_gamma_arrays()

    def test_smod_header(self) -> None:
        self.assertEqual(hashlib.sha256(self.blob).hexdigest(), ARRI_MOD_SHA)
        info = parse_smod(self.blob, ARRI_MOD_PATH.name)
        self.assertEqual((info.version, info.name, info.hook_count), (2, "Arrivederci", 0))
        self.assertFalse(info.has_reloc)
        self.assertTrue(info.lifecycle)

    def test_on_off_idempotent_and_restores_stock(self) -> None:
        m = A6100Machine(self.blob, self.img, "/tmp_bt/mods/arrivederci.log")
        self.assertEqual(m.on(1).strip(), "arrivederci on=1 gamma=w color=u sabin=n lut3d=n")
        rec = m.record()
        self.assertEqual(rec[:96], self.g_arri)
        self.assertEqual(rec[96:105], [3, 3, 4, 4, 3, 3, 3, 4, 3])

        changed = [i for i, (x, y) in enumerate(zip(self.img, m.image())) if x != y]
        self.assertTrue(changed)
        self.assertTrue(all(REC31_VA - B <= i < REC31_VA - B + 96 * 4 for i in changed))

        self.assertEqual(m.on(1).strip(), "arrivederci on=1 gamma=a color=u sabin=n lut3d=n")
        self.assertEqual(m.off(0).strip(), "arrivederci on=0 gamma=w color=u sabin=n lut3d=n")
        self.assertEqual(m.image(), self.img)
        self.assertEqual(m.off(0).strip(), "arrivederci on=0 gamma=a color=u sabin=n lut3d=n")

    def test_legacy_gamma_and_fail_closed_guards(self) -> None:
        img_leg = bytearray(self.img)
        struct.pack_into("<96I", img_leg, REC31_VA - B, *self.g_legacy)
        m_leg_on = A6100Machine(self.blob, bytes(img_leg), "/tmp_bt/mods/arrivederci.log")
        self.assertEqual(m_leg_on.on(1).strip(), "arrivederci on=1 gamma=l color=u sabin=n lut3d=n")
        self.assertEqual(m_leg_on.record()[:96], self.g_arri)

        m_leg_off = A6100Machine(self.blob, bytes(img_leg), "/tmp_bt/mods/arrivederci.log")
        self.assertEqual(m_leg_off.off(0).strip(), "arrivederci on=0 gamma=l color=u sabin=n lut3d=n")
        self.assertEqual(m_leg_off.image(), self.img)

        img_foreign = bytearray(self.img)
        struct.pack_into("<I", img_foreign, REC31_VA - B + 20 * 4, 0x12345678)
        m_for = A6100Machine(self.blob, bytes(img_foreign), "/tmp_bt/mods/arrivederci.log")
        self.assertEqual(m_for.on(1).strip(), "arrivederci on=1 gamma=x color=u sabin=n lut3d=n")
        self.assertEqual(m_for.image(), bytes(img_foreign))
        self.assertEqual(m_for.off(0).strip(), "arrivederci on=0 gamma=x color=u sabin=n lut3d=n")
        self.assertEqual(m_for.image(), bytes(img_foreign))

    def test_open_mmap_and_write_verify_failures(self) -> None:
        m_open = A6100Machine(self.blob, self.img, "/tmp_bt/mods/arrivederci.log")
        m_open.deny.add("/dev/mem")
        self.assertEqual(m_open.on(1).strip(), "arrivederci on=1 gamma=o color=u sabin=n lut3d=n")
        self.assertEqual(m_open.mapped, [])

        m_mmap = A6100Machine(self.blob, self.img, "/tmp_bt/mods/arrivederci.log")
        m_mmap.fail_mmap = True
        self.assertEqual(m_mmap.on(1).strip(), "arrivederci on=1 gamma=m color=u sabin=n lut3d=n")
        self.assertEqual(m_mmap.image(), self.img)

        m_ver = A6100Machine(self.blob, self.img, "/tmp_bt/mods/arrivederci.log")
        m_ver.inject_write_faults(0, 96)
        m_ver.stuck[REC31_VA + 10 * 4] = self.g_stock[10]
        self.assertEqual(m_ver.on(1).strip(), "arrivederci on=1 gamma=v color=u sabin=n lut3d=n")

    def test_sony_ec_evaluator_on_off_and_syscalls(self) -> None:
        m = A6100Machine(self.blob, self.img, "/tmp_bt/mods/arrivederci.log")
        stock_500 = m.sony_ec(500, wide=0)
        stock_800 = m.sony_ec(800, wide=0)
        m.on(1)
        arri_500 = m.sony_ec(500, wide=0)
        arri_800 = m.sony_ec(800, wide=0)
        self.assertNotEqual((arri_500, arri_800), (stock_500, stock_800))
        self.assertGreater(arri_800, stock_800)  # ARRI curve extends above 803 (up to 990)
        m.off(0)
        self.assertEqual((m.sony_ec(500, wide=0), m.sony_ec(800, wide=0)), (stock_500, stock_800))
        self.assertEqual({p for p, _f in m.opened}, {"/dev/mem", "/tmp_bt/mods/arrivederci.log"})
        self.assertEqual({pa for pa, _prot in m.mapped}, {REC31_PA & ~0xFFF})


if __name__ == "__main__":
    unittest.main()
