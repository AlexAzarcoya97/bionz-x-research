"""E8152. Replay stock resource binding, cross-worker publication and both consumers."""

import unittest

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_mode_timing_callers import initialized_guest, writes


class FormatterPublication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_preview_and_movie_bound_slots(self):
        source, published = 0x6433D980, 0x64352D50
        first_table = [0xFC0A5200, 0xFC0A5300, 0xFC0A5400, 0xFC0A5294]
        table_words = [36, 36, 36, 6]
        second_table = [0xFC0A5550, 0xFC0A5750]
        for resource, base in ((0x37, 0), (0x39, 0xFC000000)):
            with self.subTest(resource=resource):
                guest, _ = initialized_guest()
                vm = guest.vm
                channel = 0x6433DC84
                self.assertEqual(guest.call(0x63CD64CE, resource, channel, source, 0), 0)
                self.assertEqual(word(vm, channel), 1)
                self.assertEqual([word(vm, source + off) for off in (0xD0, 0x124)], [base, base])
                self.assertEqual(guest.call(0x63D24F10, published, source), published)
                self.assertEqual(word(vm, published + 0xD0), base)

                # The callback takes the copied +0xcc slot. The sibling uses
                # the bound source +0x120 slot directly. Calibration is zeroed.
                params = guest.scratch + 0x2000
                vm.mem_write(params, bytes(0x1D8))
                guest.call(0x63D42FA4, params, published)
                first = writes(guest)
                # The sibling's independent prerequisite in both stock modes.
                put(vm, 0x6433EB0C, 0xF3000000)
                guest.call(0x63DC7154, 0x6440A7B8, source, 0x6433E538)
                second = writes(guest)
                for observed, starts, lengths in ((first, first_table, table_words),
                                                   (second, second_table, [128, 20])):
                    observed = [address for _, address, _ in observed]
                    for start, count in zip(starts, lengths):
                        addresses = range(start, start + count * 4, 4)
                        self.assertEqual([a for a in observed if a in addresses],
                                         list(addresses) if base else [])
                self.assertEqual((guest.external, guest.service), ([], []))

                if base:
                    # Independent global vetoes for these two accessors.
                    self.assertEqual(word(vm, 0x645ABA54), 0x64040240)
                    put(vm, 0x64040264, 0x24)
                    self.assertEqual(guest.call(0x63787FD8, published, 0), 0)
                    self.assertEqual(guest.call(0x63788074, source, 0), 0)
