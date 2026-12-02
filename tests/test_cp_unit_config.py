"""Tests for the CP unit-config contract (tools/research/cp_unit_config.py).

The byte layout asserted here is the one FUN_00C00FA8 (cpapp-b.bin VA 0x00C00FA8) reads;
every offset check is paired with a constraint check so a wrong offset cannot pass by
accident.  The `DmmCfg.bin` cases run only when the (git-ignored) firmware capture is
present: they assert a byte-exact round trip (parse the file, rebuild it, compare), that
the observed-content fixture reproduces `DmmCfg.bin[0x0000:0x0190]` byte for byte, and
that the model reproduces the pointers and headers measured on the guest in E9218
(`cp-run-042/043`).
"""
from __future__ import annotations

import struct
import unittest
from pathlib import Path

from tools.research import cp_unit_config as ucc

ROOT = Path(__file__).resolve().parents[1]
DMMCFG = ROOT / "artifacts" / "a6700-boot" / "cp-fw" / "DmmCfg.bin"


def parsed_blocks(result: ucc.ParseResult, stage: str):
    """(Block, Entry list) pairs of the non-terminator block records of one stage."""
    source = result.stage_a if stage == "A" else result.stage_b
    return [
        (b.block, tuple(e.entry for e in b.entries))
        for b in source
        if not b.block.is_terminator
    ]


class RecordLayoutTests(unittest.TestCase):
    def test_entry_offsets(self) -> None:
        entry = ucc.Entry(key=0x11111111, attr=0x22223333, unit=0x444, size=0x55555555, flags=0x66666666)
        raw = entry.pack()
        self.assertEqual(len(raw), ucc.ENTRY_SIZE)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.ENTRY_KEY)[0], 0x11111111)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.ENTRY_ATTR)[0], 0x22223333)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.ENTRY_UNIT)[0], 0x444)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.ENTRY_EXTENT)[0], 0x55555555)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.ENTRY_FLAGS)[0], 0x66666666)
        # the attr word is also read as two u16 halves (+0x04 low, +0x06 high)
        self.assertEqual(struct.unpack_from("<HH", raw, ucc.ENTRY_ATTR), (0x3333, 0x2222))
        self.assertEqual((entry.attr_lo, entry.attr_hi), (0x3333, 0x2222))
        self.assertEqual(ucc.unpack_entry(raw), entry)

    def test_block_offsets(self) -> None:
        payload = bytes(range(ucc.PAYLOAD_SIZE))
        block = ucc.Block(f0=0xAAAAAAAA, f4=0xBBBB, f6=0xCCCC, f8=0xDDDDDDDD, fc=0xEEEEEEEE, payload=payload)
        raw = block.pack()
        self.assertEqual(len(raw), ucc.BLOCK_SIZE)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.BLOCK_F0)[0], 0xAAAAAAAA)
        self.assertEqual(struct.unpack_from("<H", raw, ucc.BLOCK_F4)[0], 0xBBBB)
        self.assertEqual(struct.unpack_from("<H", raw, ucc.BLOCK_F6)[0], 0xCCCC)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.BLOCK_F8)[0], 0xDDDDDDDD)
        self.assertEqual(struct.unpack_from("<I", raw, ucc.BLOCK_FC)[0], 0xEEEEEEEE)
        self.assertEqual(raw[ucc.PAYLOAD_OFF:], payload)
        self.assertEqual(ucc.Block.from_bytes(raw), block)

    def test_sentinels(self) -> None:
        self.assertEqual(ucc.terminator_block().pack()[ucc.BLOCK_F8:ucc.BLOCK_F8 + 4],
                         struct.pack("<I", ucc.SENTINEL))
        for stage in ("A", "B"):
            entry = ucc.terminator_entry(stage)
            self.assertTrue(entry.is_terminator)
            self.assertEqual(struct.unpack_from("<I", entry.pack(), ucc.ENTRY_UNIT)[0], ucc.SENTINEL)

    def test_payload_size_enforced(self) -> None:
        with self.assertRaises(ucc.ContractError):
            ucc.Block(payload=b"\x00" * 4).pack()

    def test_attr_hi_five_is_representable(self) -> None:
        # FUN_00C00FA8 keeps the entry attr halves; FUN_00BFFA2E compares +0x06 with 5
        entry = ucc.Entry(attr=0x00050014)
        self.assertEqual(entry.attr_hi, 5)
        self.assertEqual(entry.attr_lo, 0x14)


class BuilderTests(unittest.TestCase):
    def test_minimal_shape(self) -> None:
        blob = ucc.build_minimal()
        self.assertEqual(len(blob), 2 * ucc.BLOCK_SIZE)
        self.assertEqual(blob[ucc.BLOCK_F8:ucc.BLOCK_F8 + 4], b"\xff\xff\xff\xff")
        self.assertEqual(blob[ucc.BLOCK_SIZE + ucc.BLOCK_F8:ucc.BLOCK_SIZE + ucc.BLOCK_F8 + 4],
                         b"\xff\xff\xff\xff")

    def test_stage_a_shape(self) -> None:
        """block, eleven records, -1 terminator, sentinel block - the measured shape."""
        blob = ucc.build_stage_a()
        # captured stage A (0x190) plus the stage-B sentinel block that completes the stream
        self.assertEqual(len(blob), 3 * ucc.BLOCK_SIZE + 12 * ucc.ENTRY_SIZE)
        self.assertEqual(blob[0x0C:0x10], b"\x00\x00\x00\x00")  # block 0 is not the sentinel
        self.assertEqual(blob[0x12C + ucc.ENTRY_UNIT:0x12C + ucc.ENTRY_UNIT + 4], b"\xff\xff\xff\xff")
        self.assertEqual(blob[0x140 + ucc.BLOCK_F8:0x140 + ucc.BLOCK_F8 + 4], b"\xff\xff\xff\xff")
        self.assertEqual(blob[0x190 + ucc.BLOCK_F8:0x190 + ucc.BLOCK_F8 + 4], b"\xff\xff\xff\xff")
        result = ucc.parse(blob)
        self.assertEqual(result.cursor, len(blob))
        self.assertEqual(result.stage_a_entries, 11)
        self.assertEqual(result.stage_b_slots, 0)
        self.assertEqual([e.entry.unit for e in result.stage_a[0].entries if not e.entry.is_terminator],
                         [0x1F, 0x0F, 0x20, 0x21, 0x2CE, 0x31, 0x22, 0x2CF, 0x0E, 0x0C, 0x392])

    def test_default_shape(self) -> None:
        blob = ucc.build_default()
        stage_a = 0x190
        self.assertEqual(blob[:stage_a], ucc.build_stage_a()[:stage_a])
        self.assertGreater(len(blob), stage_a)
        # the tail is the modelled stage-B block, its sentinel, the group section, the trailer
        self.assertEqual(blob[-ucc.TRAILER_SIZE:], ucc.TRAILER)
        parsed = ucc.parse(blob)
        groups = ucc.parse_groups(blob, parsed.cursor)
        self.assertEqual(groups.groups, [(gid, list(ids)) for gid, ids in ucc.GROUPS])
        self.assertEqual(groups.trailer, ucc.TRAILER)
        self.assertEqual(groups.trailer_offset, len(blob))

    def test_builder_rejects_invalid_configs(self) -> None:
        too_many = ucc.Block(entries=tuple(ucc.Entry(unit=i & 0x8FF) for i in range(ucc.STAGE_A_SLOTS)))
        with self.assertRaises(ucc.ContractError):
            ucc.build_stream((too_many,))
        with self.assertRaises(ucc.ContractError):
            ucc.build_stream((ucc.Block(entries=(ucc.Entry(unit=0x900),)),))
        with self.assertRaises(ucc.ContractError):
            ucc.build_stream((), (ucc.Block(fc=ucc.STAGE_B_INDEX_MAX + 1),))
        with self.assertRaises(ucc.ContractError):
            ucc.build_stream((ucc.Block(), ucc.Block()))

    def test_validate_reports_limits(self) -> None:
        findings = ucc.validate((ucc.Block(), ucc.Block()), (ucc.Block(fc=0x401),))
        messages = " ".join(f.message for f in findings)
        self.assertIn("terminator block", messages)
        self.assertIn("0x401", messages)


class ParserModelTests(unittest.TestCase):
    def test_default_round_trip(self) -> None:
        blob = ucc.build_default()
        result = ucc.parse(blob)
        self.assertEqual(len(result.stage_a), 2)
        self.assertEqual(len(result.stage_b), 2)
        self.assertTrue(result.stage_a[-1].block.is_terminator)
        self.assertTrue(result.stage_b[-1].block.is_terminator)
        self.assertEqual(result.stage_a_entries, 11)
        self.assertEqual(result.stage_b_entries, 2)
        self.assertEqual(result.stage_a_slots, 12)  # 1 block + 11 entries
        self.assertEqual(result.stage_b_slots, 3)  # (1 + 2) for the single block
        self.assertEqual(result.cursor, len(blob) - len(ucc.build_groups(ucc.GROUPS)) - len(ucc.TRAILER))
        # the parser's own view: block 0 points at the stage-A entry area, the sentinel at 0
        self.assertEqual(result.stage_a[0].entry_pointer, ucc.TABLE_A_ENTRIES)
        self.assertEqual(result.stage_a[1].entry_pointer, 0)
        self.assertEqual(result.stage_b[0].entry_pointer, ucc.TABLE_B_ENTRIES)
        self.assertEqual(result.stage_b[1].entry_pointer, 0)
        self.assertEqual(result.stage_a[0].entries[0].entry, ucc.EXTENTS[0])
        self.assertEqual([e.entry.unit for e in result.stage_a[0].entries if not e.entry.is_terminator],
                         [0x1F, 0x0F, 0x20, 0x21, 0x2CE, 0x31, 0x22, 0x2CF, 0x0E, 0x0C, 0x392])
        self.assertEqual(result.entries[-1].entry.unit, ucc.SENTINEL)
        self.assertEqual(result.units, {0x223: [0], 0x224: [0]})
        self.assertEqual(result.block_ordinals, {1: 0})
        # the modelled stage-B block carries the measured block-0 header
        self.assertEqual((result.stage_b[0].block.f8, result.stage_b[0].block.fc), (0x1F, 1))

    def test_minimal_parses_but_is_not_consumable(self) -> None:
        result = ucc.parse(ucc.build_minimal())
        self.assertEqual(result.stage_a, [result.stage_a[0]])
        self.assertEqual(result.stage_a_slots, 0)
        self.assertEqual(result.stage_b_slots, 0)
        # the only stage-A record is the terminator: block 0 keeps +0x00 = 0, and
        # FUN_00BFFA2E dereferences that field, so the minimal stream is parser-legal only.
        self.assertEqual(result.stage_a[0].block.f0, 0)
        self.assertEqual(result.stage_a[0].entry_pointer, 0)

    def test_stage_a_two_blocks_need_a_terminator(self) -> None:
        good = ucc.build_stream((ucc.Block(),), ())
        self.assertEqual(len(ucc.parse(good).stage_a), 2)
        # two normal blocks push the parser to a third block read, which faults
        two_blocks = ucc.build_stream((ucc.Block(), ucc.Block()), (), strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(two_blocks)
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("stage A", ctx.exception.reason)

    def test_stage_a_slot_bound(self) -> None:
        entries = [ucc.Entry(unit=0x10 + i) for i in range(ucc.STAGE_A_SLOTS - 1)]
        ok = ucc.build_stream((ucc.Block(entries=tuple(entries)),), ())
        self.assertEqual(ucc.parse(ok).stage_a_entries, ucc.STAGE_A_SLOTS - 1)
        self.assertEqual(ucc.parse(ok).stage_a_slots, ucc.STAGE_A_SLOTS)
        # one more entry makes the terminator read itself exceed 0x40
        over = ucc.build_stream((ucc.Block(entries=tuple(entries + [ucc.Entry(unit=0x99)])),), (),
                               strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(over)
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("slot counter", ctx.exception.reason)

    def test_unit_id_bound(self) -> None:
        boundary = ucc.build_stream((ucc.Block(entries=(ucc.Entry(unit=ucc.UNIT_KEY_MAX),)),), ())
        self.assertEqual(ucc.parse(boundary).stage_a_entries, 1)
        over = ucc.build_stream((ucc.Block(entries=(ucc.Entry(unit=ucc.UNIT_KEY_MAX + 1),)),), (),
                               strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(over)
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("unit id", ctx.exception.reason)
        stage_b = ucc.build_stream((), (ucc.Block(entries=(ucc.Entry(unit=0x900),)),), strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(stage_b)
        self.assertIn("unit id", ctx.exception.reason)

    def test_stage_b_block_index_bound(self) -> None:
        ok = ucc.build_stream((), (ucc.Block(fc=ucc.STAGE_B_INDEX_MAX),))
        self.assertEqual(ucc.parse(ok).block_ordinals, {ucc.STAGE_B_INDEX_MAX: 0})
        over = ucc.build_stream((), (ucc.Block(fc=ucc.STAGE_B_INDEX_MAX + 1),), strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(over)
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("+0x0C", ctx.exception.reason)

    def test_stage_b_block_slot_bound(self) -> None:
        ok_entries = tuple(ucc.Entry(unit=0x100 + i) for i in range(ucc.STAGE_B_BLOCK_SLOTS - 1))
        ok = ucc.build_stream((), (ucc.Block(entries=ok_entries),))
        self.assertEqual(ucc.parse(ok).stage_b_slots, ucc.STAGE_B_BLOCK_SLOTS)
        over_entries = tuple(ucc.Entry(unit=0x100 + i) for i in range(ucc.STAGE_B_BLOCK_SLOTS))
        over = ucc.build_stream((), (ucc.Block(entries=over_entries),), strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(over)
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("block slot counter", ctx.exception.reason)

    def test_stage_b_total_slot_bound(self) -> None:
        entries = tuple(ucc.Entry(unit=0x100 + i) for i in range(ucc.STAGE_B_BLOCK_SLOTS - 1))
        blocks = tuple(ucc.Block(fc=i + 1, entries=entries) for i in range(6))
        self.assertGreater(6 * ucc.STAGE_B_BLOCK_SLOTS, ucc.STAGE_B_SLOTS)
        blob = ucc.build_stream((), blocks, strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(blob)
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("stage B slot counter", ctx.exception.reason)

    def test_stage_b_block_count_bound(self) -> None:
        blocks = tuple(ucc.Block(fc=i + 1) for i in range(ucc.STAGE_B_BLOCK_READS + 1))
        blob = ucc.build_stream((), blocks, strict=False)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(blob)
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("stage B read", ctx.exception.reason)

    def test_flagged_counters(self) -> None:
        flagged = ucc.Entry(unit=0x223, flags=0x40000000 | 0x08000000)
        plain = ucc.Entry(unit=0x224, flags=0x0000010F)
        result = ucc.parse(ucc.build_stream((), (ucc.Block(entries=(plain, flagged, plain)),)))
        self.assertEqual(result.flagged, [0x223])
        self.assertEqual(result.flag_count, 1)
        self.assertEqual(result.flag27_count, 1)
        self.assertEqual(result.flag27_word, 0)
        # a second bit-27 entry moves the bookkeeping word to counter value 1
        second = ucc.Entry(unit=0x225, flags=0x40000000 | 0x08000000)
        result = ucc.parse(ucc.build_stream((), (ucc.Block(entries=(flagged, second)),)))
        self.assertEqual(result.flag27_word, 1)
        self.assertEqual(result.flag27_count, 2)
        # 0x00C01208 caps the bit-27/bookkeeping counter at 8 flagged entries, one per unit
        eight = tuple(ucc.Entry(unit=0x300 + i, flags=0x40000000) for i in range(8))
        self.assertEqual(ucc.parse(ucc.build_stream((), (ucc.Block(entries=eight),))).flag_count, 8)
        nine = tuple(ucc.Entry(unit=0x300 + i, flags=0x40000000) for i in range(9))
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(ucc.build_stream((), (ucc.Block(entries=nine),), strict=False))
        self.assertTrue(ctx.exception.fatal)
        self.assertIn("bit-27 counter", ctx.exception.reason)
        # the 0x20-entry array guard at 0x00C011DC only trips after a non-flagged entry
        # follows the 32nd flagged one, which the 8-entry cap makes unreachable
        self.assertEqual(ucc.FLAG_LIST_MAX, 0x20)
        self.assertEqual(ucc.FLAG27_MAX, 7)

    def test_truncated_stream_is_not_fatal(self) -> None:
        blob = ucc.build_stage_a()
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(blob[:-1])
        self.assertFalse(ctx.exception.fatal)
        self.assertIn("blob ends", ctx.exception.reason)
        with self.assertRaises(ucc.ParseError) as ctx:
            ucc.parse(blob[:0x88])  # inside the first block's entry list
        self.assertFalse(ctx.exception.fatal)
    def test_group_section(self) -> None:
        groups = [(0x700, (0x63A,)), (0x63A, (0x700, 0x701)), (0x17B7, ())]
        blob = ucc.build_groups(groups)
        section = ucc.parse_groups(blob, 0)
        self.assertEqual(section.groups, [(gid, list(ids)) for gid, ids in groups])
        self.assertEqual(section.cursor, len(blob))
        self.assertEqual(section.trailer, b"")
        with self.assertRaises(ucc.ContractError):
            ucc.build_groups(((ucc.SENTINEL, (1,)),))
        with self.assertRaises(ucc.ContractError):
            ucc.build_groups(((1, (ucc.SENTINEL,)),))


class DmmCfgTests(unittest.TestCase):
    """The captured CP `/DmmCfg.bin` must satisfy exactly this contract."""

    @classmethod
    def setUpClass(cls) -> None:
        if not DMMCFG.exists():
            raise unittest.SkipTest(f"capture not present: {DMMCFG}")
        cls.data = DMMCFG.read_bytes()
        cls.result = ucc.parse(cls.data)
        cls.groups = ucc.parse_groups(cls.data, cls.result.cursor)

    def test_stage_a(self) -> None:
        stage_a = self.result.stage_a
        self.assertEqual(len(stage_a), 2)
        self.assertFalse(stage_a[0].block.is_terminator)
        self.assertEqual(stage_a[0].entries[0].offset, 0x50)
        self.assertEqual(stage_a[0].entries[-1].entry.unit, ucc.SENTINEL)
        self.assertEqual(stage_a[0].entries[-1].offset, 0x12C)
        self.assertEqual(self.result.stage_a_entries, 11)
        self.assertEqual(self.result.stage_a_slots, 12)
        self.assertEqual(stage_a[1].block.f8, ucc.SENTINEL)
        self.assertEqual(stage_a[1].block.fc, 0)
        self.assertEqual(stage_a[1].offset, 0x140)

    def test_stage_a_extent_list(self) -> None:
        extents = [e.entry for e in self.result.stage_a[0].entries if not e.entry.is_terminator]
        self.assertEqual(
            extents[:4],
            [
                ucc.Entry(key=0x10000000, attr=0x00080014, unit=0x1F, size=0x04200000, flags=1),
                ucc.Entry(key=0x14200000, attr=0x00080014, unit=0x0F, size=0x04B00000, flags=1),
                ucc.Entry(key=0x18D00000, attr=0x00080014, unit=0x20, size=0x02B00000, flags=1),
                ucc.Entry(key=0x1B800000, attr=0x00080014, unit=0x21, size=0x06300000, flags=1),
            ],
        )
        # the last two extents are the two identity windows the resolver uses
        self.assertEqual(
            [(e.key, e.attr, e.size, e.flags) for e in extents[-2:]],
            [(0xFE000000, 0x11, 0x500000, 0x10000), (0xFE800000, 0x11, 0x500000, 0x10000)],
        )

    def test_stage_b(self) -> None:
        stage_b = self.result.stage_b
        self.assertEqual(len(stage_b), 177)  # 176 blocks plus the sentinel block
        self.assertEqual(self.result.stage_b_blocks, 176)
        self.assertEqual(self.result.stage_b_entries, 1016)
        self.assertEqual(self.result.stage_b_slots, 1192)
        self.assertEqual(stage_b[0].offset, 0x190)
        self.assertEqual(stage_b[-1].block.f8, ucc.SENTINEL)
        self.assertEqual(stage_b[-1].offset, 0x95B0)
        self.assertEqual(self.result.cursor, 0x9600)
        # +0x0C runs 1..0xB0 in stream order
        self.assertEqual([b.block.fc for b in stage_b[:-1]], list(range(1, 0xB1)))
        self.assertEqual(self.result.block_ordinals[0xB0], 0xAF)
        stage_b_units = {e.entry.unit for b in stage_b for e in b.entries
                         if not e.entry.is_terminator}
        self.assertEqual(len(self.result.units), len(stage_b_units))

    def test_group_section_and_trailer(self) -> None:
        self.assertEqual(self.groups.start, 0x9600)
        self.assertEqual(len(self.groups.groups), 345)
        self.assertEqual(sum(len(ids) for _, ids in self.groups.groups), 345)
        self.assertEqual(self.groups.cursor, 0xAB98)
        self.assertEqual(self.groups.trailer_offset, len(self.data))
        self.assertEqual(
            self.groups.trailer, b"for ilc8g8g26m-ipsxcp    2025/01/16 15:20:57"
        )
        self.assertEqual(len(self.groups.trailer), ucc.TRAILER_SIZE)

    def test_byte_exact_round_trip(self) -> None:
        stream_end = self.result.cursor
        self.assertEqual(ucc.rebuild(self.result), self.data[:stream_end])
        tail = ucc.build_groups(self.groups.groups) + self.groups.trailer
        self.assertEqual(tail, self.data[stream_end:])

    def test_observed_stage_a_fixture_is_byte_identical(self) -> None:
        """The observed-content fixture must reproduce the capture up to the sentinel block."""
        self.assertEqual(ucc.build_stage_a()[:0x190], self.data[:0x190])
        self.assertEqual(ucc.build_default()[:0x190], self.data[:0x190])
        self.assertEqual([e.unit for e in ucc.EXTENTS], [e.entry.unit for e in
                         self.result.stage_a[0].entries if not e.entry.is_terminator])
        self.assertEqual([(gid, list(ids)) for gid, ids in ucc.GROUPS], self.groups.groups[:2])
        self.assertEqual(ucc.TRAILER, self.groups.trailer)
        self.assertEqual(ucc.STAGE_B_BLOCK0[0], self.result.stage_b[0].block.f8)
        self.assertEqual(ucc.STAGE_B_BLOCK0[1], self.result.stage_b[0].block.fc)
        self.assertEqual(ucc.STAGE_B_ENTRIES0, tuple(e.entry for e in self.result.stage_b[0].entries[:2]))

    def test_runtime_measured_landmarks(self) -> None:
        """Values measured on the guest in cp-run-042/043 (E9218).

        ``[0x019D8074] = 0x09A08E00`` (preloaded blob), ``[0x019D8078] = 0xABC4`` (whole
        file consumed), ``[0x019D8070] = 0x025B6A68`` (registry installed),
        ``[0x023A3C60] = 0x0257B7A4``, ``[0x023A3D00] = {0x0257BCA4, 0x1F, 1}`` and
        ``0x025B6A68 = {0x173762, 0x025B8A68, 0x170D0B, 0x025B8A70}``.
        """
        self.assertEqual(self.result.cursor, 0x9600)  # parser stops at the group section
        self.assertEqual(self.groups.start, self.result.cursor)
        self.assertEqual(self.groups.trailer_offset, 0xABC4)  # [0x019D8078] after the trailer
        self.assertEqual(self.groups.trailer_offset, len(self.data))
        self.assertEqual(len(self.groups.groups), 345)  # group reader ran to its sentinel
        self.assertEqual(ucc.GROUP_TABLE_BASE, 0x025B6A68)  # [0x019D8070]
        # [0x023A3C60] and [0x023A3D00]: the parser's own block pointers
        self.assertEqual(self.result.stage_a[0].entry_pointer, 0x0257B7A4)
        self.assertEqual(self.result.stage_a[0].entry_pointer, ucc.TABLE_A_ENTRIES)
        first = self.result.stage_b[0]
        self.assertEqual(first.entry_pointer, ucc.TABLE_B_ENTRIES)  # 0x0257BCA4
        self.assertEqual(first.block.f8, 0x1F)
        self.assertEqual(first.block.fc, 1)
        # 0x025B6A68 = {0x173762, 0x025B8A68, 0x170D0B, 0x025B8A70}
        self.assertEqual([gid for gid, _ in self.groups.groups[:2]], [0x173762, 0x170D0B])
        self.assertEqual(self.groups.member_pointers()[:2], [0x025B8A68, 0x025B8A70])
        # and the modelled fixture reproduces the same three landmarks
        fixture = ucc.parse(ucc.build_default())
        self.assertEqual(fixture.stage_b[0].entry_pointer, ucc.TABLE_B_ENTRIES)
        self.assertEqual((fixture.stage_b[0].block.f8, fixture.stage_b[0].block.fc), (0x1F, 1))

    def test_validate_accepts_captured_records(self) -> None:
        findings = ucc.validate(
            [block for block, _ in parsed_blocks(self.result, "A")],
            [block for block, _ in parsed_blocks(self.result, "B")],
        )
        self.assertEqual([f for f in findings if f.level == "error"], [])

    def test_capture_is_a_valid_parser_stream(self) -> None:
        self.assertEqual(len(self.data), 43972)
        self.assertLessEqual(self.result.stage_a_slots, ucc.STAGE_A_SLOTS)
        self.assertLessEqual(self.result.stage_b_slots, ucc.STAGE_B_SLOTS)
        for entry in self.result.entries:
            if not entry.entry.is_terminator:
                self.assertLessEqual(entry.entry.unit, ucc.UNIT_KEY_MAX)


if __name__ == "__main__":
    unittest.main()
