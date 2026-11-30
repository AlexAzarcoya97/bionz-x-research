"""Tests for tools/research/cp_loader.py (a6700 CP container extraction, E9217/F13).

Two layers, matching the repository pattern for evidence parsers:

* constructed fixtures pin the header/record grammar and the fail-closed checks
  without any firmware input;
* real-file checks are skipped when ``artifacts/a6700-boot/cp-fw`` is absent and
  otherwise assert the exact numbers recorded in docs/evidence/9230-a6700-cp-loader-stage.md.

No QEMU, camera, USB or /dev/mem access.
"""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

from tools.research.cp_loader import (
    ContainerError,
    parse_cpir,
    parse_dmm_config,
    parse_dmm_tail,
    parse_mis_head,
    parse_seq_table,
)

CP_FW = Path(__file__).resolve().parents[1] / "artifacts/a6700-boot/cp-fw"


def build_cpir(sizes: tuple[int, ...] = (0x10, 0x20)) -> bytes:
    count = len(sizes)
    table = bytearray()
    for index, size in enumerate(sizes):
        table += struct.pack("<IHHIII", size, 8 + index, 4, 0, 0, 0)
    payload = sum(sizes)
    total = 0x1C + len(table) + 4 + payload
    head = (b"CPIR" + struct.pack("<HH", 1, 0)
            + struct.pack("<III", total, 0x1C, 0x14)
            + struct.pack("<HH", count, 0) + struct.pack("<I", 4))
    return head + bytes(table) + b"\x00" * 4 + bytes(range(payload))


def build_mis(offsets: tuple[int, ...], base: int = 0xFE080000, total: int = 0x400) -> bytes:
    head = b"MIS_HEAD" + struct.pack("<II", total, base) + struct.pack("<HH", 0, len(offsets))
    body = b"".join(struct.pack("<I", off) for off in offsets)
    return (head + body).ljust(total, b"\x00")


def build_dmm() -> bytes:
    def block(ident: int, index: int, records: list[tuple[int, ...]], f10: int = 0) -> bytes:
        head = struct.pack("<5I", 0, 0, ident, index, f10).ljust(0x50, b"\x00")
        out = bytearray(head)
        for rec in records:
            out += struct.pack("<5I", *rec)
        out += struct.pack("<5I", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 1)
        return bytes(out)

    data = bytearray()
    data += block(0x00, 0, [(1, 2, 0x1F, 3, 1)])
    data += struct.pack("<5I", 0, 0, 0xFFFFFFFF, 0, 0).ljust(0x50, b"\x00")  # section end
    data += block(0x1F, 1, [(4, 5, 0x223, 6, 1), (7, 8, 0x224, 9, 1)], f10=0x1010101)
    data += struct.pack("<5I", 0, 0, 0xFFFFFFFF, 0, 0).ljust(0x50, b"\x00")
    data += struct.pack("<3I", 0x52, 0, 0x170D0C) + struct.pack("<I", 0xFFFFFFFF)
    data += b"for test    2025/01/16 15:20:57".ljust(0x80, b"\x00")
    return bytes(data)


def build_seq() -> bytes:
    entries = ((0x1000, 0, "first"), (0x2000, 0x8000, "second"), (0, 0, "end on seq tbl"))
    out = bytearray()
    for func, arg, name in entries:
        out += struct.pack("<QQ", func, arg) + name.encode().ljust(16, b"\x00")
    return bytes(out)


class CpirTests(unittest.TestCase):
    def test_header_and_records(self) -> None:
        img = parse_cpir(build_cpir())
        self.assertEqual(img.version, (1, 0))
        self.assertEqual(img.count, 2)
        self.assertEqual(img.record_size, 0x14)
        self.assertEqual(img.payload_offset, 0x1C + 2 * 0x14 + 4)
        self.assertEqual(img.payload_size, 0x30)
        self.assertEqual(img.records[0].width, 8)
        self.assertEqual(img.records[1].height, 4)
        self.assertEqual(img.payload_slice(1), (img.payload_offset + 0x10,
                                               img.payload_offset + 0x30))

    def test_magic_mismatch_is_rejected(self) -> None:
        with self.assertRaises(ContainerError):
            parse_cpir(b"XPIQ" + bytes(0x40))

    def test_size_sum_mismatch_is_rejected(self) -> None:
        data = bytearray(build_cpir())
        struct.pack_into("<I", data, 0x08, len(data) + 0x10)
        with self.assertRaises(ContainerError):
            parse_cpir(bytes(data))


class MisTests(unittest.TestCase):
    def test_images_are_split_at_the_next_offset(self) -> None:
        mis = parse_mis_head(build_mis((0x40, 0x140, 0x240)))
        self.assertEqual(mis.base, 0xFE080000)
        self.assertEqual(mis.count, 3)
        self.assertEqual([i.address for i in mis.images],
                         [0xFE080040, 0xFE080140, 0xFE080240])
        self.assertEqual(mis.images[1].end, 0xFE080240)
        self.assertEqual(mis.images[2].end, 0xFE080400)

    def test_unsorted_offsets_are_rejected(self) -> None:
        with self.assertRaises(ContainerError):
            parse_mis_head(build_mis((0x140, 0x40)))

    def test_truncated_header_is_rejected(self) -> None:
        with self.assertRaises(ContainerError):
            parse_mis_head(b"MIS_HEAD" + bytes(8))


class DmmTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = build_dmm()
        self.cfg = parse_dmm_config(self.data)

    def test_blocks_and_terminators(self) -> None:
        self.assertEqual([b.id for b in self.cfg.blocks], [0x00, 0x1F])
        self.assertEqual([b.index for b in self.cfg.blocks], [0, 1])
        self.assertEqual(self.cfg.terminator_offsets, (0x78, 0x154))
        self.assertEqual(len(self.cfg.blocks[1].records), 2)
        self.assertEqual(self.cfg.blocks[1].records[1].id, 0x224)

    def test_walk_stops_without_guessing(self) -> None:
        self.assertIn("block index", self.cfg.stop_reason)
        self.assertTrue(self.cfg.tail)

    def test_tail_table_shape(self) -> None:
        rows = parse_dmm_tail(self.data, self.cfg.parsed_end)
        self.assertEqual(rows, ((0x52, 0, 0x170D0C),))

    def test_out_of_range_record_id_truncates_the_walk(self) -> None:
        data = bytearray(build_dmm())
        struct.pack_into("<I", data, 0x50 + 2 * 4, 0x900)
        cfg = parse_dmm_config(bytes(data))
        self.assertEqual(cfg.blocks, ())
        self.assertIn("record id 0x900", cfg.stop_reason)


class SeqTests(unittest.TestCase):
    def test_entries_stop_at_the_zero_function(self) -> None:
        entries = parse_seq_table(build_seq(), 0, 0xFE049000)
        self.assertEqual([e.name for e in entries], ["first", "second", "end on seq tbl"])
        self.assertEqual(entries[1].arg, 0x8000)

    def test_non_ascii_name_is_rejected(self) -> None:
        data = bytearray(build_seq())
        data[16:20] = b"\x01\x02\x03\x04"
        with self.assertRaises(ContainerError):
            parse_seq_table(bytes(data), 0, 0)


@unittest.skipUnless(CP_FW.is_dir(), "artifacts/a6700-boot/cp-fw not present")
class RealContainerTests(unittest.TestCase):
    """Pins the numbers recorded in docs/evidence/9230-a6700-cp-loader-stage.md."""

    def test_cpir_database(self) -> None:
        img = parse_cpir((CP_FW / "cpImg.dat").read_bytes())
        self.assertEqual(img.count, 552)
        self.assertEqual(img.total_size, 0x1CC600)
        self.assertEqual(img.table_offset, 0x1C)
        self.assertEqual(img.payload_offset, 0x2B40)
        self.assertEqual(img.payload_size, 0x1C9AC0)
        self.assertEqual((img.records[0].size, img.records[0].width, img.records[0].height),
                         (0x500, 32, 20))
        self.assertEqual(img.records[-1].size, 0x10E0)

    def test_mis_head_three_images(self) -> None:
        mis = parse_mis_head((CP_FW / "MIS.bin").read_bytes())
        self.assertEqual((mis.total_size, mis.base, mis.count), (0x1D200, 0xFE080000, 3))
        self.assertEqual(mis.offsets, (0xA00, 0xC200, 0x13200))
        self.assertEqual([i.address for i in mis.images],
                         [0xFE080A00, 0xFE08C200, 0xFE093200])

    def test_dmm_config_stream(self) -> None:
        data = (CP_FW / "DmmCfg.bin").read_bytes()
        cfg = parse_dmm_config(data)
        self.assertEqual(len(cfg.blocks), 177)
        self.assertEqual(cfg.terminator_offsets, (0x140, 0x95B0))
        self.assertEqual(cfg.parsed_end, 0x9600)
        self.assertEqual(cfg.blocks[0].id, 0x00)
        self.assertEqual(len(cfg.blocks[0].records), 11)
        self.assertEqual(cfg.blocks[1].id, 0x1F)
        self.assertEqual(len(cfg.blocks[1].records), 112)
        self.assertEqual([b.index for b in cfg.blocks], list(range(177)))
        rows = parse_dmm_tail(data, cfg.parsed_end)
        self.assertEqual(len(rows), 345)
        self.assertTrue(data[cfg.parsed_end + 0x1590:].startswith(b"\xff\xff\xff\xff\x00\x00\x00\x00"
                                                                  b"for ilc8g8g26m-ipsxcp"))

    def test_loader_spi_sequence_table(self) -> None:
        entries = parse_seq_table((CP_FW / "loader_spi.bin").read_bytes(), 0x9748, 0xFE049000)
        self.assertEqual(len(entries), 13)
        self.assertEqual(entries[0].name, "CM:ldr_common_")
        self.assertEqual(entries[1].func, 0xFE04D0B0)
        self.assertEqual(entries[-1].name, "end on seq tbl")
        self.assertEqual(entries[-1].func, 0)


if __name__ == "__main__":
    unittest.main()
