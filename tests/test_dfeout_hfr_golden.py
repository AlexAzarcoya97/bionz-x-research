"""E8143. Replay the 120p 100M driver's ordered acquisition, setup and start."""

import hashlib
import struct
import unittest

from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_mode_timing_callers import banks, initialized_guest, mode_record, writes
from tests.test_dfeout_preview_driver_sequence import trace_digest


class HfrGolden(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_recorded_warm_hfr_setup_and_start(self):
        guest, allocations = initialized_guest()
        vm = guest.vm
        status, sync, param = mode_record(guest, 0x46)
        self.assertEqual(status, 0)
        # The live channel-3 worker's first 0x144 bytes differ from the stock
        # mode record only in these two identical calibration triplets.
        for offset in (0xE2, 0x136):
            vm.mem_write(param + offset, struct.pack("<3H", 2346, 1564, 2819))
        self.assertEqual(hashlib.sha256(vm.mem_read(param, 0x144)).hexdigest(),
                         "9b9643d553709945d597778c219281e78534ce19f8edd03f2988afc5c266a103")
        vm.mem_write(sync, struct.pack("<9I", 0x46, 1, 0, 0, 0xFFFFFFFF, 0, 7, 0, 0))

        slot = guest.scratch + 0xA500
        vm.mem_write(0x201F00, struct.pack("<3I", slot, 0, 0))
        self.assertEqual(guest.call(0x63D37FBC, guest.scratch + 0x1000, 0x46, 0, 0), 0)
        channel = word(vm, slot)
        self.assertEqual(channel, 1)
        acquire = writes(guest)
        self.assertEqual(len(acquire), 46)
        self.assertEqual(trace_digest([acquire]),
                         "960a96f17d553ead82aa50afd01a72d710b42cda251b0508c7d0861916f89ad9")

        manager = guest.call(0x638A81D0)
        self.assertEqual(guest.call(0x63D200E8, manager, param, sync), 0)
        # Live cached mode and effective divisor, followed by the last observed
        # scheduler register value before the parameter call.
        put(vm, 0x641E3E94, 1)
        put(vm, 0x641E3E14, 72)
        put(vm, 0xFC098284, 0x40000000)
        self.assertEqual(guest.call(0x63D1FFF2, manager, channel, param, sync), 0)
        setup = writes(guest)
        self.assertEqual(len(setup), 345)
        self.assertEqual(trace_digest([setup]),
                         "f7ce409c5e9aea0306e1af91c5f2f4557d8caa44447dd57847ab1791ffbd0093")
        self.assertEqual(guest.call(0x63D20078, manager, channel, 0), 0)
        self.assertEqual(writes(guest), [
            (0x637861B0, 0xFC0AD610, 1), (0x63784A50, 0xFC0A1410, 1),
            (0x63783994, 0xFC0A1310, 1), (0x637846B4, 0xFC0A1210, 1)])
        self.assertEqual((allocations, guest.external, guest.service), ([24], [], []))
