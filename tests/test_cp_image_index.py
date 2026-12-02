"""Tests for tools/research/cp_image_index.py on a tiny hand-assembled ARM+Thumb-2 image."""
from __future__ import annotations

import contextlib
import io
import struct
import tempfile
import unittest
from pathlib import Path

from tools.research.cp_image_index import Image, main

BASE = 0x8000


def build() -> Image:
    buf = bytearray(0x90)
    buf[0:12] = b"hello world\x00"
    w = lambda off, *ws: buf.__setitem__(slice(off, off + 4 * len(ws)), struct.pack(f"<{len(ws)}I", *ws))
    h = lambda off, *hs: buf.__setitem__(slice(off, off + 2 * len(hs)), struct.pack(f"<{len(hs)}H", *hs))
    # ARM function at 0x8010: push {r4,lr}; ldr r0,=str; movw/movt r1; ldr r2,=mmio; sub r3,pc,#0x2c; pop
    w(0x10, 0xE92D4010, 0xE59F0024, 0xE3081000, 0xE3401000, 0xE59F201C, 0xE24F302C, 0xE8BD8010, 0xEBFFFFF7)  # last: bl 0x8010 at 0x802C
    w(0x40, BASE, 0xF1042000)
    # Thumb function at 0x8060: push {r4,lr}; ldr r0,=str; movw/movt r1; ldr.w r2,=mmio; subw r3,pc,#0x74; pop
    h(0x60, 0xB510, 0x4807, 0xF248, 0x0100, 0xF2C0, 0x0100, 0xF8DF, 0x2014, 0xF2AF, 0x0374, 0xBD10, 0xF7FF, 0xFFF3)  # last: bl 0x8060 at 0x8076
    w(0x80, BASE, 0xF1042000)
    return Image(bytes(buf), BASE)


class IndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self.img = build()

    def test_strings(self) -> None:
        self.assertEqual(self.img.strings("hello"), [(BASE, "hello world")])

    def test_string_xrefs_both_modes(self) -> None:
        got = {(r.addr, r.mode, r.kind) for r in self.img.xrefs(BASE)}
        want = {(0x8014, "arm", "ldr"), (0x8018, "arm", "movw/movt"), (0x8024, "arm", "adr"),
                (0x8062, "thumb", "ldr"), (0x8064, "thumb", "movw/movt"), (0x8070, "thumb", "adr")}
        self.assertTrue(want <= got, want - got)

    def test_mmio_literals(self) -> None:
        refs = self.img.xrefs(0xF1042000)
        self.assertEqual({(r.addr, r.mode) for r in refs}, {(0x8020, "arm"), (0x806C, "thumb")})
        self.assertEqual({r.pool for r in refs}, {0x8044, 0x8084})

    def test_callers(self) -> None:
        self.assertEqual([(r.addr, r.mode) for r in self.img.callers(0x8010)], [(0x802C, "arm")])
        self.assertEqual([(r.addr, r.mode) for r in self.img.callers(0x8060)], [(0x8076, "thumb")])

    def test_function_start_heuristic(self) -> None:
        self.assertEqual(self.img.func_start(0x8024, "arm"), (0x8010, 0x14))
        self.assertEqual(self.img.func_start(0x806C, "thumb"), (0x8060, 0xC))
        self.assertIsNone(self.img.func_start(0x8008, "arm"))

    def test_cli_queries(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "img.bin"
            path.write_bytes(self.img.data)
            outs = {}
            for q in (["strings", "hello"], ["xref", "hello"], ["xref", "0x8000"], ["mmio", "--prefix", "0xF1"],
                      ["mmio", "--pages"], ["callers", "0x8010"]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(main([str(path), "--base", "0x8000", "query", *q]), 0)
                outs[" ".join(q)] = buf.getvalue()
        self.assertIn("'hello world'", outs["strings hello"])
        self.assertIn("0x00008018 arm   movw/movt", outs["xref hello"])
        self.assertEqual(outs["xref hello"].count("\n"), outs["xref 0x8000"].count("\n"))
        self.assertIn("0xf1042000: 2 refs", outs["mmio --prefix 0xF1"])
        self.assertIn("page 0xf1042000: 2 refs", outs["mmio --pages"])
        self.assertIn("0x0000802c arm   bl", outs["callers 0x8010"])


if __name__ == "__main__":
    unittest.main()
