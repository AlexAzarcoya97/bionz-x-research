"""Tests for the idt_cam.bin structural decoder (shard D1A, E2759).

The container is built synthetically here, so the layout rules are checked
without firmware: one top block, one class-A section and one class-B section
with a kind-2 segment, then the 68-slot directory. Each negative test breaks
one rule and expects the decoder to fail closed.
"""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "research"))

import idt_cam_container as container  # noqa: E402

TOP_ATTR = 0x2000
CLASS_B_ATTR2 = 0x4001000
UNION = 0x3


def _table(attr0, segments, terminator):
    """segments: list of (descriptor_first, descriptor_second, size, next_attr)."""
    words = [0, attr0]
    start = 0
    for index, (first, second, size, next_attr) in enumerate(segments):
        words += [first, second]
        start += size
        if index + 1 < len(segments):
            words += [start, next_attr]
    words += [terminator, container.TERMINATOR_ATTR, 0, 0]
    return words


def _kind1(size):
    second = (size - 1) << 16
    return second | 0x4000, second


def _kind2(size):
    first = 0x80000000 | ((size - 1) << 16) | 0x4000
    second = 0x40000000 | ((size // 3 - 1) << 16) | 0x200
    return first, second


def _tail(word8):
    tail = [0, 0x48000, 0x48200, 0x48100, 0x48160, 0x49D00, 0x3FF80000,
            0x4825C, 0, 0x481C0, 0x48C08, 0xAFCD900F, 0x11, 0x22, 0x33]
    tail[container.TAIL_SLOT_WORD] = word8
    return tail


def _block(header, table, region=0xC0, table_offset=0x80):
    body = bytearray(region)
    struct.pack_into(f"<{len(header)}I", body, 0, *header)
    struct.pack_into(f"<{len(table)}I", body, table_offset, *table)
    return body


def build(mutate=None):
    """Return a valid synthetic container; ``mutate`` edits the parts first."""
    top_table = _table(0, [(*_kind1(0x10), 0x10, TOP_ATTR), (*_kind1(0x10), 0x10, 0)], 1)
    a_table = _table(0, [(*_kind1(0x20), 0x20, 0)], 1)
    b_table = _table(TOP_ATTR, [(*_kind1(0x10), 0x10, CLASS_B_ATTR2),
                                (*_kind2(0x18), 0x18, 0)], 2)
    parts = {"top_table": top_table, "a_table": a_table, "b_table": b_table,
             "fill": container.FILL_BYTE, "b_word16": TOP_ATTR}
    if mutate:
        mutate(parts)
    directory = 0x300
    file_size = directory + container.DIRECTORY_SLOTS * 4
    top = [0xB03B003D, (UNION << 16) | 0x3442, 0x20000004, 0xE0, 0xC0, 0xE0,
           file_size, directory, 0x80, len(parts["top_table"]) * 4, 0x7800, 0x682]
    end = 0x80 + len(parts["top_table"]) * 4
    top += [end, end - 1, end, end - 1, TOP_ATTR] + _tail(UNION)
    a_hdr = [0xB033003D, (1 << 16) | 0x3442, 0x20000104, 0xE0, 0xC0, 0xE0, 0, 0,
             0x80, len(parts["a_table"]) * 4, 0x7800, 0x682]
    end = 0x80 + len(parts["a_table"]) * 4
    a_hdr += [end, end - 1, end, end - 1] + _tail((1 << 16) | 1)
    b_hdr = [0xB01F003D, (2 << 16) | 0x3452, 0x20000204, 0, 0xC0, 0xF0, 0, 0,
             0x80, len(parts["b_table"]) * 4, 0, 0x682, 0, 0, 0, 0, parts["b_word16"]]
    raw = bytearray([parts["fill"]]) * directory
    raw[0:0xC0] = _block(top, parts["top_table"])
    raw[0x100:0x1C0] = _block(a_hdr, parts["a_table"])
    raw[0x200:0x2C0] = _block(b_hdr, parts["b_table"])
    for offset, length in ((0, 0xE0), (0x100, 0xE0), (0x200, 0xF0)):
        for index in range(offset + 0xC0, offset + length):
            raw[index] = 0xA5  # payload bytes
    slots = [0] * container.DIRECTORY_SLOTS
    slots[1], slots[2] = 0x100, 0x200
    raw += struct.pack(f"<{container.DIRECTORY_SLOTS}I", *slots)
    return bytes(raw)


class DescriptorTests(unittest.TestCase):
    def test_kind1_size(self):
        self.assertEqual(container.decode_descriptor(0x023F4000, 0x023F0000),
                         {"kind": 1, "size": 0x240})

    def test_kind2_size_is_three_times_units(self):
        decoded = container.decode_descriptor(0x8BFF4000, 0x43FF0200)
        self.assertEqual(decoded, {"kind": 2, "size": 0xC00, "units_of_3": 0x400})

    def test_kind2_unit_mismatch_fails(self):
        with self.assertRaises(container.ContainerError):
            container.decode_descriptor(0x8BFF4000, 0x43FE0200)

    def test_kind1_missing_flag_fails(self):
        with self.assertRaises(container.ContainerError):
            container.decode_descriptor(0x023F0000, 0x023F0000)


class ContainerTests(unittest.TestCase):
    def parse(self, raw):
        return container.parse(raw, expected_size=len(raw))

    def test_synthetic_container_decodes(self):
        parsed = self.parse(build())
        self.assertEqual(parsed["directory_used"], 2)
        self.assertEqual(parsed["class_counts"], {"top": 1, "A": 1, "B": 1})
        self.assertEqual(parsed["top_segment_attrs"], [TOP_ATTR])
        self.assertEqual(parsed["group_bits_union"], UNION)
        b_block = parsed["blocks"][2]
        self.assertEqual([s["size"] for s in b_block["segments"]], [0x10, 0x18])
        self.assertEqual([s["start"] for s in b_block["segments"]], [0, 0x10])
        self.assertEqual(b_block["segments"][1]["attr"], CLASS_B_ATTR2)
        self.assertEqual(b_block["length"], 0xF0)  # align16(0xC0 + 0x28)
        view = container.summary(parsed)
        self.assertEqual(view["blocks"][2]["segments"][1]["size"], "0x18")

    def test_wrong_size_fails(self):
        raw = build()
        with self.assertRaises(container.ContainerError):
            container.parse(raw, expected_size=len(raw) + 1)

    def test_bad_fill_fails(self):
        def mutate(parts):
            parts["fill"] = 0
        with self.assertRaises(container.ContainerError):
            self.parse(build(mutate))

    def test_wrong_terminator_fails(self):
        def mutate(parts):
            parts["b_table"][-4] = 4
        with self.assertRaises(container.ContainerError):
            self.parse(build(mutate))

    def test_word16_must_match_first_attr(self):
        def mutate(parts):
            parts["b_word16"] = 0x4000
        with self.assertRaises(container.ContainerError):
            self.parse(build(mutate))

    def test_segment_size_change_breaks_length(self):
        def mutate(parts):
            parts["a_table"][2:4] = list(_kind1(0x40))
        with self.assertRaises(container.ContainerError):
            self.parse(build(mutate))

    def test_class_a_tail_must_carry_slot(self):
        raw = bytearray(build())
        struct.pack_into("<I", raw, 0x100 + 0x40 + 4 * container.TAIL_SLOT_WORD, 0x20001)
        with self.assertRaises(container.ContainerError):
            self.parse(bytes(raw))

    def test_slot_tag_must_match_directory(self):
        raw = bytearray(build())
        struct.pack_into("<I", raw, 0x208, 0x20000304)
        with self.assertRaises(container.ContainerError):
            self.parse(bytes(raw))

    def test_cli_rejects_wrong_identity(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "idt_cam.bin"
            path.write_bytes(build())
            self.assertEqual(container.main([str(path)]), 2)


if __name__ == "__main__":
    unittest.main()
