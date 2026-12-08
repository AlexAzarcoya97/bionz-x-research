"""Tests for the av-cam DMM unit-consumer scanner (D2B, E2767).

The pure parts (value lattice, message pairing, wrapper and return
resolution) run on hand-built facts. The Thumb-2 dataflow runs on a few
hand-encoded functions; those tests skip when capstone is not installed.
"""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "research"))

import dmm_unit_consumers as scanner  # noqa: E402

try:
    import capstone  # noqa: F401
    HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover - depends on the host
    HAVE_CAPSTONE = False

C = scanner.const


def store(site, base, off, width, value):
    return {"site": site, "base": base, "off": off, "width": width, "value": value}


class LatticeTests(unittest.TestCase):
    def test_merge_unions_constants(self):
        self.assertEqual(scanner.merge(C(1), C(2)), C(1, 2))

    def test_merge_with_unknown_is_unknown(self):
        self.assertIsNone(scanner.merge(C(1), None))
        self.assertIsNone(scanner.merge(C(1), ("p", 0)))

    def test_branch_mnemonics(self):
        for name in ("b", "b.w", "beq", "bne.w"):
            self.assertTrue(scanner.is_branch(name), name)
        for name in ("bl", "blx", "bx", "bic", "bics", "bfi"):
            self.assertFalse(scanner.is_branch(name), name)


class MessageSiteTests(unittest.TestCase):
    def test_pairs_opcode_unit_and_class(self):
        base = ("p", 1)
        sites = scanner.message_sites([
            store(0x10, base, 0x0C, 2, C(1)),
            store(0x14, base, 0x10, 4, ("p", 0)),
            store(0x18, base, 0x20, 2, C(0x55)),
        ])
        self.assertEqual(sites, [{"opcode": 1, "opcode_site": 0x10, "unit_site": 0x14,
                                  "value": ("p", 0)}])

    def test_requires_message_class(self):
        base = ("p", 1)
        self.assertEqual(scanner.message_sites([
            store(0x10, base, 0x0C, 2, C(1)),
            store(0x14, base, 0x10, 4, ("p", 0)),
        ]), [])

    def test_handle_opcode_is_not_a_unit_message(self):
        base = ("p", 1)
        self.assertEqual(scanner.message_sites([
            store(0x10, base, 0x0C, 2, C(4)),  # FreeUnit carries a handle
            store(0x14, base, 0x10, 4, C(0x276)),
            store(0x18, base, 0x20, 2, C(0x55)),
        ]), [])

    def test_stack_offsets_are_normalised(self):
        sites = scanner.message_sites([
            store(0x10, ("sp", -0x80), 0x0C, 2, C(2)),
            store(0x14, ("sp", -0x90), 0x20, 4, C(0x276)),
            store(0x18, ("sp", -0x80), 0x20, 2, C(0x55)),
        ])
        self.assertEqual([s["value"] for s in sites], [C(0x276)])


class ResolveTests(unittest.TestCase):
    def test_wrapper_constant_and_return_consumers(self):
        summaries = {
            0x100: {"messages": [{"opcode": 1, "opcode_site": 0x104, "unit_site": 0x108,
                                  "value": ("p", 0)}], "calls": [], "returns": []},
            0x200: {"messages": [], "returns": [],
                    "calls": [{"site": 0x204, "target": 0x100,
                               "args": [("p", 1), None, None, None]}]},
            0x300: {"messages": [], "returns": [],
                    "calls": [{"site": 0x304, "target": 0x200,
                               "args": [None, C(0x274, 0x276), None, None]},
                              {"site": 0x308, "target": 0x200,
                               "args": [None, ("ret", 0x400), None, None]},
                              {"site": 0x30C, "target": 0x200,
                               "args": [None, ("t", 1, 1), None, None]}]},
            0x400: {"messages": [], "calls": [], "returns": [C(0x2E1), C(0x326)]},
        }
        result = scanner.resolve(summaries)
        self.assertIn((0x200, 1), result["sinks"])
        found = sorted((c["unit"], c["site"], c["via"]) for c in result["consumers"])
        self.assertEqual(found, [(0x274, 0x304, "constant"), (0x276, 0x304, "constant"),
                                 (0x2E1, 0x308, "return"), (0x326, 0x308, "return")])

    def test_table_index_sink_and_write_check(self):
        summaries = {
            0x100: {"messages": [{"opcode": 1, "opcode_site": 0x104, "unit_site": 0x108,
                                  "value": ("p", 0)}], "calls": [], "returns": []},
            0x200: {"messages": [], "returns": [], "calls": [
                {"site": 0x204, "target": 0x100,
                 "args": [("tbl", 0x5000, 2, 1), None, None, None]}]},
            0x300: {"messages": [], "returns": [], "calls": [
                {"site": 0x304, "target": 0x200, "args": [None, C(1), None, None]},
                {"site": 0x308, "target": 0x200, "args": [None, None, None, None]}]},
            0x400: {"messages": [], "calls": [], "returns": [], "const_stores": [0x5004]},
        }
        result = scanner.resolve(summaries, read_word={0x5004: 0x209}.get)
        self.assertEqual([(c["unit"], c["site"], c["via"]) for c in result["consumers"]],
                         [(0x209, 0x304, "table-index 1")])
        self.assertEqual(result["table_entries"], {0x5000: [0x5004]})
        self.assertEqual(result["table_writes"], {0x5000: [(0x400, 0x5004)]})

    def test_table_sinks_need_a_word_reader(self):
        summaries = {
            0x100: {"messages": [{"opcode": 1, "opcode_site": 0, "unit_site": 0,
                                  "value": ("p", 0)}], "calls": [], "returns": []},
            0x200: {"messages": [], "returns": [], "calls": [
                {"site": 0x204, "target": 0x100,
                 "args": [("tbl", 0x5000, 2, 1), None, None, None]}]},
            0x300: {"messages": [], "returns": [], "calls": [
                {"site": 0x304, "target": 0x200, "args": [None, C(1), None, None]}]},
        }
        self.assertEqual(scanner.resolve(summaries)["consumers"], [])

    def test_call_entries(self):
        functions = [(0x100, 0x20), (0x200, 0x40)]
        extra = scanner.call_entries(functions, [0x1FC, 0x110, 0x300, 0x100])
        self.assertEqual(extra, [(0x110, 0x10), (0x1FC, 0x44)])

    def test_mixed_return_paths_are_not_constant(self):
        self.assertIsNone(scanner.constant_returns({"returns": [C(1), None]}))
        self.assertEqual(scanner.constant_returns({"returns": [C(1), C(2)]}),
                         frozenset({1, 2}))


def _bl(source: int, target: int) -> bytes:
    offset = target - (source + 4)
    s = (offset >> 24) & 1
    i1, i2 = (offset >> 23) & 1, (offset >> 22) & 1
    j1, j2 = (~(i1 ^ s)) & 1, (~(i2 ^ s)) & 1
    first = 0xF000 | (s << 10) | ((offset >> 12) & 0x3FF)
    second = 0xD000 | (j1 << 13) | (j2 << 11) | ((offset >> 1) & 0x7FF)
    return struct.pack("<HH", first, second)


def _movw(rd: int, imm: int) -> bytes:
    first = 0xF240 | (((imm >> 11) & 1) << 10) | ((imm >> 12) & 0xF)
    second = (((imm >> 8) & 7) << 12) | (rd << 8) | (imm & 0xFF)
    return struct.pack("<HH", first, second)


def _h(*values: int) -> bytes:
    return struct.pack(f"<{len(values)}H", *values)


BASE = 0x1000
BUILDER, WRAPPER, CONSUMER, RETURNER = 0x1000, 0x1020, 0x1040, 0x1060


def _image() -> bytes:
    image = bytearray(0x80)
    builder = _h(0x2301, 0x818B, 0x6108, 0x2355, 0x840B, 0x4770)
    # movs r3,#1; strh r3,[r1,#0xc]; str r0,[r1,#0x10]; movs r3,#0x55;
    # strh r3,[r1,#0x20]; bx lr
    image[0x00:0x00 + len(builder)] = builder
    wrapper = _h(0xB500, 0x4608) + _bl(WRAPPER + 4, BUILDER) + _h(0xBD00)
    # push {lr}; mov r0,r1; bl builder; pop {pc}
    image[0x20:0x20 + len(wrapper)] = wrapper
    consumer = (_h(0xB500) + _movw(1, 0x276) + _bl(CONSUMER + 6, WRAPPER)
                + _bl(CONSUMER + 10, RETURNER) + _h(0x4601)
                + _bl(CONSUMER + 16, WRAPPER) + _h(0xBD00))
    # push {lr}; movw r1,#0x276; bl wrapper; bl returner; mov r1,r0;
    # bl wrapper; pop {pc}
    image[0x40:0x40 + len(consumer)] = consumer
    returner = _movw(0, 0x2E1) + _h(0x4770)
    image[0x60:0x60 + len(returner)] = returner
    return bytes(image)


@unittest.skipUnless(HAVE_CAPSTONE, "capstone is not installed")
class ThumbDataflowTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = scanner.Analyzer(_image(), BASE)
        self.summaries = {va: scanner.summarize(self.analyzer, va, 0x20)
                          for va in (BUILDER, WRAPPER, CONSUMER, RETURNER)}

    def test_builder_message(self):
        messages = self.summaries[BUILDER]["messages"]
        self.assertEqual([(m["opcode"], m["value"]) for m in messages], [(1, ("p", 0))])

    def test_if_then_else_keeps_both_values(self):
        # cmp r0,#1; ite eq; movs r0,#0x12; movs r0,#0x34; bx lr
        code = _h(0x2801, 0xBF0C, 0x2012, 0x2034, 0x4770)
        analyzer = scanner.Analyzer(bytes(code), BASE)
        summary = scanner.summarize(analyzer, BASE, len(code))
        self.assertEqual(scanner.constant_returns(summary), frozenset({0x12, 0x34}))

    def test_if_then_merges_with_the_old_value(self):
        # movs r0,#0x12; cmp r1,#1; it ne; movne r0,r2; bx lr
        code = _h(0x2012, 0x2901, 0xBF18, 0x4610, 0x4770)
        analyzer = scanner.Analyzer(bytes(code), BASE)
        summary = scanner.summarize(analyzer, BASE, len(code))
        self.assertIsNone(scanner.constant_returns(summary))

    def _fold_image(self):
        image = bytearray(0x60)
        # 0x00: ldr r3,[pc,#4] -> literal at 0x08; ldr r0,[r3,#4]; bx lr
        image[0x00:0x06] = _h(0x4B01, 0x6858, 0x4770)
        struct.pack_into("<I", image, 0x08, BASE + 0x20)
        struct.pack_into("<2I", image, 0x20, 0x111, 0x2E1)  # read-only table
        # 0x40: ldr r3,[pc,#8] -> literal at 0x4c; add r3,pc; ldr r0,[r3]; bx lr
        image[0x40:0x48] = _h(0x4B02, 0x447B, 0x6818, 0x4770)
        struct.pack_into("<I", image, 0x4C, (BASE + 0x20 - (BASE + 0x46)) & 0xFFFFFFFF)
        return bytes(image)

    def test_readonly_load_is_folded_only_when_enabled(self):
        image = self._fold_image()
        plain = scanner.summarize(scanner.Analyzer(image, BASE), BASE, 6)
        self.assertIsNone(scanner.constant_returns(plain))
        folded = scanner.summarize(
            scanner.Analyzer(image, BASE, [(BASE + 0x20, BASE + 0x28)]), BASE, 6)
        self.assertEqual(scanner.constant_returns(folded), frozenset({0x2E1}))

    def test_load_outside_readonly_is_not_folded(self):
        analyzer = scanner.Analyzer(self._fold_image(), BASE, [(BASE + 0x30, BASE + 0x38)])
        self.assertIsNone(scanner.constant_returns(scanner.summarize(analyzer, BASE, 6)))

    def test_indexed_load_by_parameter_is_a_table_value(self):
        image = bytearray(0x40)
        # ldr r3,[pc,#4] -> literal at 0x08; ldr.w r0,[r3,r1,lsl #2]; bx lr
        image[0x00:0x08] = _h(0x4B01, 0xF853, 0x0021, 0x4770)
        struct.pack_into("<I", image, 0x08, BASE + 0x20)
        analyzer = scanner.Analyzer(bytes(image), BASE)
        analyzer.indexed_tables = [(BASE + 0x20, BASE + 0x30)]
        result = analyzer.analyze(BASE, 8)
        self.assertEqual([r["r0"] for r in result["returns"]],
                         [("tbl", BASE + 0x20, 2, 1)])
        plain = scanner.Analyzer(bytes(image), BASE).analyze(BASE, 8)
        self.assertNotEqual(plain["returns"][0]["r0"], ("tbl", BASE + 0x20, 2, 1))

    def test_pc_relative_pointer_is_folded(self):
        analyzer = scanner.Analyzer(self._fold_image(), BASE, [(BASE + 0x20, BASE + 0x28)])
        summary = scanner.summarize(analyzer, BASE + 0x40, 8)
        self.assertEqual(scanner.constant_returns(summary), frozenset({0x111}))

    def test_end_to_end_consumers(self):
        result = scanner.resolve(self.summaries)
        found = sorted((c["unit"], c["via"], c["function"]) for c in result["consumers"])
        self.assertEqual(found, [(0x276, "constant", CONSUMER),
                                 (0x2E1, "return", CONSUMER)])
        chain = [step["function"] for step in result["consumers"][0]["chain"]]
        self.assertEqual(chain, [CONSUMER, WRAPPER, BUILDER])


if __name__ == "__main__":
    unittest.main()
