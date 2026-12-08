"""Tests for the userspace DMM unit-consumer scan (D2B, E2769 and E2771).

Everything runs on hand-built inputs: PLT stub words, store lists, and
per-file call summaries. No firmware is needed. The sweep test skips when
capstone is not installed.
"""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "research"))

import dmm_unit_consumers as core  # noqa: E402
import dmm_userspace_consumers as scan  # noqa: E402

try:
    import capstone  # noqa: F401
    HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover - depends on the host
    HAVE_CAPSTONE = False

C = core.const


def store(site, base, off, width, value):
    return {"site": site, "base": base, "off": off, "width": width, "value": value}


class PltTests(unittest.TestCase):
    def test_rotated_immediate(self):
        self.assertEqual(scan._rot(0x600), 0x00000000)
        self.assertEqual(scan._rot(0xC00), 0x00000000)
        self.assertEqual(scan._rot(0xA01), 0x00001000)  # 1 ror 20

    def test_stub_resolves_to_got_symbol(self):
        base, stub = 0x0, 0x100
        # add ip, pc, #0, 12 ; add ip, ip, #0x1000 (0x01 ror 20) ; ldr pc, [ip, #0x24]!
        words = (0xE28FC600, 0xE28CCA01, 0xE5BCF024)
        raw = bytearray(0x200)
        struct.pack_into("<3I", raw, stub, *words)
        slot = stub + 8 + 0x1000 + 0x24
        plt = scan.parse_plt(bytes(raw), base, stub, stub + 12, {slot: "mcmn_dmm_alloc"})
        self.assertEqual(plt[stub], "mcmn_dmm_alloc")
        self.assertEqual(plt[stub - 4], "mcmn_dmm_alloc")

    def test_non_stub_words_are_skipped(self):
        raw = bytes(0x40)
        self.assertEqual(scan.parse_plt(raw, 0, 0, 0x40, {}), {})


class MessageTests(unittest.TestCase):
    def test_opcode_and_unit_four_bytes_apart(self):
        base = ("t", 1, 6)
        sites = scan.userspace_messages([
            store(0x10, base, 0x00, 2, C(1)),
            store(0x14, base, 0x04, 4, ("p", 0)),
        ])
        self.assertEqual([(s["opcode"], s["value"]) for s in sites], [(1, ("p", 0))])

    def test_handle_opcode_is_ignored(self):
        base = ("t", 1, 6)
        self.assertEqual(scan.userspace_messages([
            store(0x10, base, 0x00, 2, C(4)),
            store(0x14, base, 0x04, 4, ("p", 0)),
        ]), [])

    def test_non_elf_file_is_not_loaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blob.bin"
            path.write_bytes(b"not an elf")
            self.assertIsNone(scan.load_elf(path))


def _info(plt=None, exports=None):
    return {"plt": plt or {}, "exports": exports or {}}


class ResolveTests(unittest.TestCase):
    def test_cross_file_wrapper_constant_and_return(self):
        files = {
            "lib/libDmm.so": _info(exports={0x100: "dmm_alloc"}),
            "lib/libApp.so": _info(plt={0x20: "dmm_alloc", 0x30: "unit_for_mode"},
                                   exports={0x400: "app_alloc"}),
            "lib/libMode.so": _info(exports={0x500: "unit_for_mode"}),
        }
        summaries = {
            "lib/libDmm.so": {0x100: {"calls": [], "returns": []}},
            "lib/libApp.so": {
                # wrapper: passes its r1 into dmm_alloc(r0) through the PLT
                0x400: {"returns": [], "calls": [
                    {"site": 0x404, "target": 0x20, "args": [("p", 1), None, None, None]}]},
                # consumers: a constant set, and the return of another file's export
                0x600: {"returns": [], "calls": [
                    {"site": 0x604, "target": 0x400, "args": [None, C(0x220, 0x284), None, None]},
                    {"site": 0x608, "target": 0x400,
                     "args": [None, ("ret", 0x30), None, None]},
                    {"site": 0x60C, "target": 0x400, "args": [None, None, None, None]}]},
            },
            "lib/libMode.so": {0x500: {"calls": [], "returns": [C(0x3A3), C(0x3A4)]}},
        }
        seeds = [{"file": "lib/libDmm.so", "symbol": "dmm_alloc", "va": 0x100,
                  "param": 0, "opcodes": (1,)}]
        result = scan.resolve(files, summaries, seeds)
        found = sorted((c["unit"], c["site"], c["via"]) for c in result["consumers"])
        self.assertEqual(found, [(0x220, 0x604, "constant"), (0x284, 0x604, "constant"),
                                 (0x3A3, 0x608, "return"), (0x3A4, 0x608, "return")])
        chain = [step["file"] for step in result["consumers"][0]["chain"]]
        self.assertEqual(chain, ["lib/libApp.so", "lib/libApp.so", "lib/libDmm.so"])

    def test_constant_builder_is_a_consumer(self):
        files = {"lib/s.so": _info(exports={0x100: "dmm_alloc"})}
        summaries = {"lib/s.so": {0x100: {"calls": [], "returns": []}}}
        seeds = [{"file": "lib/s.so", "symbol": "dmm_alloc", "va": 0x100, "param": None,
                  "opcodes": (1,), "checked_opcodes": [1], "constants": [0x192],
                  "unit_site": 0x120}]
        result = scan.resolve(files, summaries, seeds)
        self.assertEqual([(c["unit"], c["site"], c["via"]) for c in result["consumers"]],
                         [(0x192, 0x120, "builder-constant")])
        self.assertEqual(result["sinks"], {})

    def test_wrong_parameter_is_not_a_sink(self):
        files = {"lib/a.so": _info(exports={0x100: "dmm_alloc"})}
        summaries = {"lib/a.so": {
            0x100: {"calls": [], "returns": []},
            0x200: {"returns": [], "calls": [
                {"site": 0x204, "target": 0x100, "args": [None, C(0x220), None, None]}]}}}
        seeds = [{"file": "lib/a.so", "symbol": "dmm_alloc", "va": 0x100,
                  "param": 0, "opcodes": (1,)}]
        self.assertEqual(scan.resolve(files, summaries, seeds)["consumers"], [])


@unittest.skipUnless(HAVE_CAPSTONE, "capstone is not installed")
class SweepTests(unittest.TestCase):
    def test_bl_targets_inside_text(self):
        def bl(source, target):
            offset = target - (source + 4)
            s = (offset >> 24) & 1
            j1 = (~(((offset >> 23) & 1) ^ s)) & 1
            j2 = (~(((offset >> 22) & 1) ^ s)) & 1
            return struct.pack("<HH", 0xF000 | (s << 10) | ((offset >> 12) & 0x3FF),
                               0xD000 | (j1 << 13) | (j2 << 11) | ((offset >> 1) & 0x7FF))
        raw = bytearray(0x40)
        raw[0x00:0x04] = bl(0x00, 0x20)
        raw[0x04:0x06] = struct.pack("<H", 0x4770)
        raw[0x20:0x22] = struct.pack("<H", 0x4770)
        self.assertEqual(scan.sweep_bl_targets(bytes(raw), 0, 0, 0x40), {0x20})


if __name__ == "__main__":
    unittest.main()
