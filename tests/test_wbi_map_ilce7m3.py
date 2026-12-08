"""Constructed-fixture checks for tools/research/wbi_map_ilce7m3.py (no firmware, no camera)."""
import struct
import unittest

from tools.research import wbi_map_ilce7m3 as wm


class ParseKemcoTest(unittest.TestCase):
    def test_keeps_only_wbi_parameters_in_order(self):
        text = 'kemco\nrw noatime warm.mode=2 warm.ignore_drop=1\nconsole=ttynull wbimem=0x1000@0x20021000\n' \
               'wbimem=0x8000@0x20145000 cmpr.path=/system/sabin/ssboot.bin mem=1G@0\n*\n'
        self.assertEqual(wm.parse_kemco(text), [
            ('warm.mode', '2'), ('warm.ignore_drop', '1'), ('wbimem', '0x1000@0x20021000'),
            ('wbimem', '0x8000@0x20145000'), ('cmpr.path', '/system/sabin/ssboot.bin')])


class FindTasksTest(unittest.TestCase):
    def _memory(self, comm, pid, tgid, aligned=True):
        memory = bytearray(0x400)
        offset = 0x200 if aligned else 0x201
        struct.pack_into('<II', memory, offset + wm.TASK_PID_DELTA, pid, tgid)
        memory[offset:offset + 16] = comm.encode().ljust(16, b'\x00')
        return bytes(memory), offset

    def test_matches_pid_and_tgid_before_comm(self):
        memory, offset = self._memory('im.elf', 163, 163)
        self.assertEqual(wm.find_tasks(memory, {'im.elf': 163}), {'im.elf': [offset]})

    def test_rejects_wrong_tgid_unaligned_and_longer_comm(self):
        memory, _ = self._memory('im.elf', 163, 162)
        self.assertEqual(wm.find_tasks(memory, {'im.elf': 163}), {})
        memory, _ = self._memory('im.elf', 163, 163, aligned=False)
        self.assertEqual(wm.find_tasks(memory, {'im.elf': 163}), {})
        memory, _ = self._memory('im.elfx', 163, 163)
        self.assertEqual(wm.find_tasks(memory, {'im.elf': 163}), {})


class AttributeRecordsTest(unittest.TestCase):
    def test_decodes_kobj_attribute_records_from_literal_pool(self):
        base = 0x1000
        image = bytearray(0x200)
        struct.pack_into('<I', image, 0x100, base + 0x40)            # pool -> record
        struct.pack_into('<IIII', image, 0x40, base + 0x80, 0x1A4, 0x2222, 0x3333)
        image[0x80:0x8B] = b'image_drop\x00'
        records = wm.attribute_records(bytes(image), base + 0x100, count=1, base=base)
        self.assertEqual(records, [{'record': base + 0x40, 'name': 'image_drop', 'mode': '0o644',
                                    'show': 0x2222, 'store': 0x3333}])


if __name__ == '__main__':
    unittest.main()
