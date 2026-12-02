"""E8121 original P2S transfer and control helpers for ORIL table rows 1, 3 and 4."""

import hashlib
import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_PC

from tests import test_avcam_s2_s2b_dfe_mmio_and_ctors as stock
from tests.test_avcam_s2c_mif_and_isp_contracts import _find_avcam_image


class P2sTable(unittest.TestCase):
    def test_channel_payload_and_controls(self):
        path = _find_avcam_image()
        if path is None:
            self.skipTest("local ILCE-6400 2.00 image required")
        image = path.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), stock.AVCAM_SHA256)
        harness = stock.TestAvcamS2bDfeMmioAndCtorsReplay()
        harness.blob = image
        vm, events = harness._make_uc((0xFC088000, 0xFC089000))
        executed = []
        vm.hook_add(UC_HOOK_CODE, lambda uc, va, *_: executed.append(va))
        data = bytes((0xC5 + 13*i) & 255 for i in range(256))
        vm.mem_write(stock.SCRATCH_BASE, data)

        def call(pc, *args):
            events.clear()
            executed.clear()
            result = harness._call(vm, pc, *args)
            self.assertEqual(vm.reg_read(UC_ARM_REG_PC), stock.STOP_VA)
            self.assertTrue(all(0x6378B544 <= va <= 0x6378B612 for va in executed))
            return result

        for selector, page, ctrl in ((1, 0xFC088000, 0xE00), (3, 0xFC088000, 0x800),
                                     (4, 0xFC089000, 0x800)):
            with self.subTest(selector=selector):
                self.assertEqual(struct.unpack_from("<3I", image, 0x63E1225C - stock.ORIL_BASE + 12*selector),
                                 (page + 0x300, page + ctrl, page + ctrl + 0x100))
                for size in (0, 1, 255, 256, 257):
                    self.assertEqual(call(0x6378B544, stock.SCRATCH_BASE, size, selector), int(size <= 256))
                    self.assertEqual(events, [
                        ("W", page + 0x340 + 4*i, 4, data[i]) for i in range(size if size <= 256 else 0)
                    ])
                for mode in (1, 2):
                    call(0x6378B578, mode, selector)
                    expected = [("W", page + ctrl, 4, mode)]
                    if mode == 2:
                        expected.extend(("W", page + ctrl + 8, 4, v) for v in (1, 0, 1))
                    self.assertEqual(events, expected)
                a, b = page + ctrl + 0x104, page + ctrl + 0x108
                for setter, level in ((0x6378B59C, 0), (0x6378B5C0, 1)):
                    for seed in (0xA5A57E80, 0x5A5A817F):
                        vm.mem_write(a, struct.pack("<II", seed, seed))
                        call(setter, selector)
                        expected = (seed & ~1) | level
                        self.assertEqual(events, [("R", a, 4, seed), ("W", a, 4, seed | 1),
                                                  ("R", b, 4, seed), ("W", b, 4, expected)])
                        self.assertEqual(call(0x6378B600, selector), level)
                        self.assertEqual(events, [("R", b, 4, expected)])
