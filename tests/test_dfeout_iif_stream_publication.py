"""E8153. Replay the stock mode selector, IIF stream publication and both hardware loops."""

import hashlib
import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_mode_timing_callers import initialized_guest, writes


class IifStreamPublication(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_preview_and_recording_streams_from_public_mode(self):
        guest, _ = initialized_guest()
        vm = guest.vm
        controller = 0x641D660C
        request = 0x64341244
        stream = 0x641D6B24
        iif = 0x640BCAB8
        self.assertEqual(word(vm, iif + 4), 0xF3120000)
        put(vm, controller + 4, iif)
        put(vm, controller + 0x8C, stream)
        vm.mem_write(controller + 0x71, b"\x01")

        # Stock active packet and selected slot in both stable run60 samples.
        frame = 0x64341090
        active_packet = 0x643519F4
        put(vm, 0x6434CA54 + 8, 0x64351898)
        vm.mem_write(frame + 0xE94, bytes(1))

        copies = []

        def observe_copy(uc, _pc, _size, _data):
            copies.append(tuple(uc.reg_read(r) for r in
                                (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                                 arm.UC_ARM_REG_R2, arm.UC_ARM_REG_LR)))

        vm.hook_add(UC_HOOK_CODE, observe_copy, begin=0x63AB8098, end=0x63AB8098)
        cases = (
            (3, b"\x03\x01\x05\x01", 0x63E01514,
             "49eb5a1724bbdb582673ac170429c084ab415731ff29d510c6918fc73b7303bc",
             "da64018b78bb52c28d0a701bf2b3e36188073f189cd3ab78e7f845d4d0343237"),
            (5, b"\x03\x01\x03\x01", 0x63E02F54,
             "960cf8956c67fefca3187f6b305d936fa83dcab2111418cf7cda71517561c960",
             "bbb7a3c1a4e5015ef496943b3bc7b60e0c33ea6e82f4b485fb327e9716d89018"),
        )
        for mode, fields, source, descriptor_digest, hardware_digest in cases:
            with self.subTest(mode=mode):
                copies.clear()
                # The stock mode builder selects the sensor row, calls its
                # virtual exporter and publishes the key and its packet fields.
                vm.reg_write(arm.UC_ARM_REG_R0, mode)
                vm.reg_write(arm.UC_ARM_REG_R1, 0)
                vm.reg_write(arm.UC_ARM_REG_R2, 0)
                vm.reg_write(arm.UC_ARM_REG_R3, active_packet)
                vm.reg_write(arm.UC_ARM_REG_SP, 0x201C00)
                vm.mem_write(0x201C00, bytes(12))
                vm.emu_start(0x638A6955, 0x638A69A0, count=100_000)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x638A69A0)
                row_source = 0x641E4F20 if mode == 3 else 0x641E5010
                self.assertIn((active_packet + 0x30, row_source, 0x78, 0x63CDE307), copies)
                self.assertEqual(word(vm, active_packet + 0x30), mode)
                self.assertEqual(bytes(vm.mem_read(active_packet + 8, 4)), fields)

                copies.clear()
                vm.reg_write(arm.UC_ARM_REG_R4, frame)
                vm.reg_write(arm.UC_ARM_REG_SP, 0x201C00)
                vm.emu_start(0x638F7A1F, 0x638F7A5C, count=20_000)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x638F7A5C)
                self.assertEqual(copies, [(request, active_packet, 0x144, 0x638F7A5D)])
                self.assertEqual(word(vm, request + 0x30), mode)
                self.assertEqual(guest.call(0x63CBC526, controller, request, 0), 1)
                self.assertEqual([entry for entry in copies if entry[0] == stream],
                                 [(stream, source, 0x438, 0x63CBDC0F)])
                descriptor = bytes(vm.mem_read(stream, 34 * 4))
                self.assertEqual(descriptor, bytes(vm.mem_read(source, len(descriptor))))
                self.assertEqual(hashlib.sha256(descriptor).hexdigest(), descriptor_digest)

                # Start in the separate IIF worker. Stop after its second stream
                # loop returns, with the original call and both table writes observed.
                vm.reg_write(arm.UC_ARM_REG_R4, controller)
                vm.reg_write(arm.UC_ARM_REG_R6, request)
                vm.reg_write(arm.UC_ARM_REG_SP, 0x201C00)
                guest.io.clear()
                vm.emu_start(0x63CBC001, 0x6375A466, count=100_000)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x6375A466)
                observed = writes(guest)
                self.assertEqual([pc for pc, _, _ in observed],
                                 [0x63762558] * 15 + [0x63762AC6] * 19)
                encoded = b"".join(struct.pack("<III", *item) for item in observed)
                self.assertEqual(hashlib.sha256(encoded).hexdigest(), hardware_digest)
                self.assertEqual((guest.external, guest.service), ([], []))

        # An unsupported selector must leave the preceding published stream intact.
        previous = bytes(vm.mem_read(stream, 34 * 4))
        copies.clear()
        put(vm, request + 0x30, 0xFF)
        self.assertEqual(guest.call(0x63CBC526, controller, request, 0), 0)
        self.assertEqual(copies, [])
        self.assertEqual(bytes(vm.mem_read(stream, len(previous))), previous)
