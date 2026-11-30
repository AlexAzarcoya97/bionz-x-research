"""Tests for the opt-in measured CamCore IIF/SGC sub-page window (E9247, E9258)."""
from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from tools.research import a6700_cp_run as cp

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700-cp.c"

# The four measured 4 KiB sub-pages of the E9247 §4 boot-path census.
EXPECTED = [0xF3480000, 0xF3481000, 0xF3483000, 0xF3485000]


def machine_opts(cmd: list[str]) -> str:
    return cmd[cmd.index("-M") + 1]


def strip_c_comments(src: str) -> str:
    """Remove /* ... */ and // ... so source pins only see live code."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def strip_c_strings(src: str) -> str:
    """Remove string literals (property descriptions are not regions)."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', src)


class F348OptionTests(unittest.TestCase):
    def test_default_command_is_byte_identical(self) -> None:
        # The flag is opt-in: the default machine option carries no f348 window,
        # so every earlier receipt's command stays byte-identical.
        self.assertNotIn("cp-f348-window", machine_opts(cp.build_cmd(Path("/x.bin"), "on")))

    def test_flag_appends_the_machine_option_after_the_aif_family(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True, timer_irq=True,
                           dma_window=True, aif_window=True, aif_window2=True,
                           aif_family=9, f348_window=True)
        opts = machine_opts(cmd)
        self.assertTrue(
            opts.endswith(",cp-aif-window=on,cp-aif-window2=on,cp-aif-family=9,"
                          "cp-f348-window=on"), opts)
        # The AIF switches alone never imply the f348 window.
        without = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                               timer_irq=True, dma_window=True, aif_window=True,
                               aif_window2=True, aif_family=9)
        self.assertNotIn("cp-f348-window", machine_opts(without))

    def test_flag_is_independent_of_the_count_and_the_dmac_model(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, f348_window=True, dmac_model=True)
        opts = machine_opts(cmd)
        self.assertIn(",cp-f348-window=on,cp-dmac-model=on", opts)
        self.assertNotIn("cp-aif-family", opts)


class F348SummaryTests(unittest.TestCase):
    def test_f348_summary_field(self) -> None:
        # run() records the effective flag in summary.json; a stub QEMU is
        # enough because the field is written by run() itself.
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "qemu-stub"
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
            img = Path(d) / "img.bin"
            img.write_bytes(b"\x00" * 16)
            run = Path(d) / "run"
            orig = cp.QBIN
            cp.QBIN = stub
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    cp.main([str(run), "--image", str(img), "--tomco", "none",
                             "--backup", "none", "--timeout", "2",
                             "--no-hmp-sample", "--cp-f348-window"])
            finally:
                cp.QBIN = orig
            data = json.loads((run / "summary.json").read_text())
        self.assertTrue(data["cp_f348_window"])
        self.assertFalse(data["cp_aif_window"])
        self.assertEqual(data["cp_aif_family"], 0)
        self.assertIn(",cp-f348-window=on", machine_opts(data["command"]))

    def test_summary_field_defaults_off(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "qemu-stub"
            stub.write_text("#!/bin/sh\nexit 0\n")
            stub.chmod(0o755)
            img = Path(d) / "img.bin"
            img.write_bytes(b"\x00" * 16)
            run = Path(d) / "run"
            orig = cp.QBIN
            cp.QBIN = stub
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    cp.main([str(run), "--image", str(img), "--tomco", "none",
                             "--backup", "none", "--timeout", "2",
                             "--no-hmp-sample"])
            finally:
                cp.QBIN = orig
            data = json.loads((run / "summary.json").read_text())
        self.assertFalse(data["cp_f348_window"])
        self.assertNotIn("cp-f348-window", machine_opts(data["command"]))


class F348MachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)

    def _window_block(self) -> str:
        start = self.src.index("static const hwaddr cp_f348_window_bases[")
        return self.src[start:self.src.index("};", start)]

    def test_page_list_is_exactly_the_four_measured_bases(self) -> None:
        self.assertIn("#define CP_F348_WINDOW_PAGES 4", self.src)
        block = self._window_block()
        found = [int(m, 16) for m in re.findall(r"0x([0-9A-Fa-f]{8})ULL", block)]
        self.assertEqual(found, EXPECTED)
        self.assertEqual(len(found), 4)

    def test_no_other_f348_region_exists_in_code(self) -> None:
        # Comment- and string-stripped source: every live 0xF348xxxx literal is
        # one of the four bases, and no cp_create_regs call names a 0xF348
        # address directly - the four regions come from the measured array
        # alone. The property description's not-modelled addresses are strings,
        # not regions.
        bare = strip_c_strings(self.code)
        literals = [int(m, 16) for m in re.findall(r"0xF348([0-9A-Fa-f]{4})", bare)]
        self.assertEqual([0xF3480000 + v for v in literals], EXPECTED)
        creates = re.findall(r"cp_create_regs\([^;]*\);", self.code)
        for call in creates:
            self.assertNotRegex(call, r"0xF348[0-9A-Fa-f]{4}", call)
        self.assertNotIn("0xF349", bare)
        # Exactly one f348 creation loop, and it uses the measured array.
        self.assertEqual(self.code.count("cp_f348_window_bases[i]"), 1)
        self.assertEqual(self.code.count('g_strdup_printf("cp-f348-window%d"'), 1)

    def test_window_is_default_off_behind_its_own_guard(self) -> None:
        self.assertIn("->f348_window = false;", self.src)
        self.assertIn('object_class_property_add_bool(oc, "cp-f348-window"', self.src)
        create = self.src.index("cp_create_regs(sysmem, name, cp_f348_window_bases[i],")
        loop = self.src.index("for (unsigned i = 0; i < CP_F348_WINDOW_PAGES; i++)")
        guard = self.src.rfind("if (s->f348_window) {", 0, create)
        self.assertGreater(loop, 0)
        self.assertGreater(create, loop)
        self.assertGreater(guard, 0)
        self.assertLess(guard, loop)
        # The four pages are created one at a time, never as a wide window.
        self.assertIn("CP_F348_PAGE", self.src)
        self.assertNotIn("0x10000", self._window_block())

    def test_comment_cites_the_census_and_the_not_modelled_list(self) -> None:
        self.assertIn("E9247", self.src)
        self.assertIn("50 distinct 4-byte words", self.src)
        self.assertIn("0xF3482000", self.src)
        self.assertIn("0xF3484000", self.src)
        self.assertIn("0xF3485FFF", self.src)
        self.assertIn("no interrupt, no clock, no transfer", self.src)


if __name__ == "__main__":
    unittest.main()
