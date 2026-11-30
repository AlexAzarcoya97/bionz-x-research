"""Tests for the dfeout object-base origins (tools/research/dfeout_objbase.py).

The synthetic cases run without firmware (CI). The last class needs the local
ILCE-6400 2.00 av-cam.bin and pins the E8100 counts.
"""
from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path

from tools.research import dfeout_domains as domains
from tools.research import dfeout_objbase as ob

BASE = 0x10000000
ROOT = Path(__file__).resolve().parents[1]
AVCAM = (ROOT / "firmware" / "extracted_a6400" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
         / "nflasha3_unpacked" / "av-cam.bin")
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


def _image(size: int = 0x400) -> bytearray:
    return bytearray(size)


def _put(img: bytearray, off: int, *words: int) -> None:
    struct.pack_into(f"<{len(words)}I", img, off, *words)


class TestScriptSites(unittest.TestCase):
    def test_only_referenced_scripts_on_owned_pages_become_sites(self) -> None:
        img = _image()
        # 0x100: script on the Mwrap page (owned) + one pair off the target pages.
        _put(img, 0x100, 0xFC0A7010, 7, 0xFC0AD0D0, 0, 0xFC0A7014, 3, 0)
        # 0x140: identical script nothing points at -> ignored.
        _put(img, 0x140, 0xFC0A7018, 9, 0)
        # 0x160: referenced script on the DrvSGC page (not owned) -> lead only.
        _put(img, 0x160, 0xFC0A1208, 1, 0xFC0A1220, 2, 0)
        # 0x180: unterminated run (runs into a non-device word) -> ignored.
        _put(img, 0x180, 0xFC0A701C, 1, 0x12345678)
        _put(img, 0x300, BASE + 0x100, BASE + 0x160, BASE + 0x180)
        sites, used, pairs, leads = ob.script_sites(bytes(img), BASE)
        self.assertEqual((used, pairs), (1, 2))
        self.assertEqual(leads, {"0xfc0a1000": 1})
        self.assertEqual([(s.function_va, s.site_va, s.address, s.kind, s.width, s.value) for s in sites], [
            (ob.SCRIPT_PLAYER, BASE + 0x100, 0xFC0A7010, "write", 4, 7),
            (ob.SCRIPT_PLAYER, BASE + 0x110, 0xFC0A7014, "write", 4, 3),
        ])

    def test_classes_own_only_target_pages(self) -> None:
        for cls in ob.CLASSES:
            for page in cls.pages:
                self.assertIn(page, domains.PAGE_BY_ADDR, cls.name)


class TestReplaySites(unittest.TestCase):
    def _synthetic(self) -> tuple[bytes, ob.ObjectClass]:
        img = _image()
        # ctor @0x00: ldr r1,[pc,#4] ; str r1,[r0,#4] ; bx lr ; nop ; .word 0xFC0A7000
        struct.pack_into("<4H", img, 0x00, 0x4901, 0x6041, 0x4770, 0xBF00)
        _put(img, 0x08, 0xFC0A7000)
        # method @0x10: ldr r0,[r0,#4] ; movs r1,#1 ; str r1,[r0,#0x10] ; ldr r2,[r0,#0x14]
        #               ldr r1,[r0,#0x18] ; adds r1,#1 ; str r1,[r0,#0x18] ; bx lr
        struct.pack_into("<8H", img, 0x10, 0x6840, 0x2101, 0x6101, 0x6942, 0x6981, 0x3101, 0x6181, 0x4770)
        _put(img, 0x40, BASE + 0x10 | 1)  # vtable slot 0
        cls = ob.ObjectClass(name="synthetic", ctor=BASE, vtable=BASE + 0x40, instances=((0,),),
                             calls=(ob.MethodCall(slot=0),), pages=(0xFC0A7000,))
        return bytes(img), cls

    def test_replay_records_method_sites_and_only_fill_independent_values(self) -> None:
        data, cls = self._synthetic()
        sites, stats = ob.replay_sites(data, BASE, (cls,))
        self.assertEqual(stats.incomplete_calls, [])
        self.assertEqual(stats.replayed_calls, 2)  # one call per read fill
        got = {(s.function_va, s.site_va, s.address, s.kind, s.width, s.value) for s in sites}
        m = BASE + 0x10
        self.assertEqual(got, {
            (m, m + 0x04, 0xFC0A7010, "write", 4, 1),     # constant: same under both fills
            (m, m + 0x06, 0xFC0A7014, "read", 4, None),
            (m, m + 0x08, 0xFC0A7018, "read", 4, None),
            (m, m + 0x0C, 0xFC0A7018, "write", 4, None),  # read+1: differs per fill -> no value
        })


class TestA6400ObjectBaseCounts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not AVCAM.is_file():
            raise unittest.SkipTest("local av-cam.bin not present")
        data = AVCAM.read_bytes()
        if hashlib.sha256(data).hexdigest() != AVCAM_SHA256:
            raise AssertionError("unexpected av-cam.bin SHA-256")
        cls.replay, cls.scripts, cls.stats = ob.object_base_sites(data)

    def test_e8100_counts(self) -> None:
        regs = {s.address for s in self.replay + self.scripts}
        by_domain: dict[str, int] = {}
        for a in regs:
            d = domains.domain_for_address(a)
            by_domain[d] = by_domain.get(d, 0) + 1
        self.assertEqual(by_domain, {"O2B": 50, "O1A": 2})
        self.assertIn(0xFC0A0200, regs)
        self.assertIn(0xFC0A0204, regs)
        self.assertEqual(len({s.function_va for s in self.replay + self.scripts}), 13)
        self.assertEqual((self.stats.scripts, len(self.scripts)), (12, 252))
        self.assertEqual(self.stats.script_leads, {"0xfc099000": 3, "0xfc0a1000": 48})

    def test_only_the_unbounded_outsgc_stop_poll_is_incomplete(self) -> None:
        self.assertEqual(self.stats.incomplete_calls, [
            "Camera::DFECore::Ofmt_OutSgc 0x63cd79d4 (0,) fill=0xffffffff",
            "Camera::DFECore::Ofmt_OutSgc 0x63cd79d4 (1,) fill=0xffffffff",
        ])
        self.assertEqual(set(self.stats.stub_hits), {"0x6393ff0c", "0x635dcfa4", "0x635dcfc0", "0x637856c8"})

    def test_mwrap_start_writes_carry_constant_values(self) -> None:
        writes = {(s.address, s.value) for s in self.replay if s.kind == "write" and s.value is not None}
        self.assertIn((0xFC0A0200, 0x10), writes)
        self.assertIn((0xFC0A0200, 0x20), writes)
        self.assertIn((0xFC0A7000, 1), writes)
        self.assertIn((0xFC0A7400, 1), writes)


if __name__ == "__main__":
    unittest.main()
