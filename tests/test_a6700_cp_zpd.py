"""Tests for the opt-in measured ZPD CamCore page (E9260, E9258)."""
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

# The single measured 4 KiB page of the E9260 §5.2 census.
EXPECTED = 0xF5800000


def machine_opts(cmd: list[str]) -> str:
    return cmd[cmd.index("-M") + 1]


def strip_c_comments(src: str) -> str:
    """Remove /* ... */ and // ... so source pins only see live code."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def strip_c_strings(src: str) -> str:
    """Remove string literals (property descriptions are not regions)."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', src)


class ZpdOptionTests(unittest.TestCase):
    def test_default_command_is_byte_identical(self) -> None:
        # The flag is opt-in: the default machine option carries no zpd window,
        # so every earlier receipt's command stays byte-identical.
        self.assertNotIn("cp-zpd-window", machine_opts(cp.build_cmd(Path("/x.bin"), "on")))

    def test_flag_appends_the_machine_option_after_the_f348_window(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True, timer_irq=True,
                           dma_window=True, aif_window=True, aif_window2=True,
                           aif_family=9, f348_window=True, zpd_window=True)
        opts = machine_opts(cmd)
        self.assertTrue(
            opts.endswith(",cp-aif-window=on,cp-aif-window2=on,cp-aif-family=9,"
                          "cp-f348-window=on,cp-zpd-window=on"), opts)
        # The f348 switch alone never implies the zpd window.
        without = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                               timer_irq=True, dma_window=True, aif_window=True,
                               aif_window2=True, aif_family=9, f348_window=True)
        self.assertNotIn("cp-zpd-window", machine_opts(without))

    def test_flag_precedes_the_dmac_model(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, zpd_window=True, dmac_model=True)
        opts = machine_opts(cmd)
        self.assertIn(",cp-zpd-window=on,cp-dmac-model=on", opts)
        self.assertNotIn("cp-f348-window", opts)


class ZpdSummaryTests(unittest.TestCase):
    def test_zpd_summary_field(self) -> None:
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
                             "--no-hmp-sample", "--cp-zpd-window"])
            finally:
                cp.QBIN = orig
            data = json.loads((run / "summary.json").read_text())
        self.assertTrue(data["cp_zpd_window"])
        self.assertFalse(data["cp_f348_window"])
        self.assertIn(",cp-zpd-window=on", machine_opts(data["command"]))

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
        self.assertFalse(data["cp_zpd_window"])
        self.assertNotIn("cp-zpd-window", machine_opts(data["command"]))


class ZpdMachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)

    def test_page_is_exactly_the_one_measured_base(self) -> None:
        self.assertIn("#define CP_ZPD_BASE    0xF5800000ULL", self.src)
        self.assertIn("#define CP_ZPD_PAGE    0x1000", self.src)
        bare = strip_c_strings(self.code)
        literals = [int(m, 16) for m in re.findall(r"0xF580([0-9A-Fa-f]{4})", bare)]
        self.assertEqual([0xF5800000 + v for v in literals], [EXPECTED])
        creates = re.findall(r"cp_create_regs\([^;]*\);", self.code)
        for call in creates:
            self.assertNotRegex(call, r"0xF580[0-9A-Fa-f]{4}", call)
        # Exactly one creation site, and it is the dedicated ZPD page.
        self.assertEqual(self.code.count("cp_create_zpd(sysmem)"), 1)
        self.assertEqual(self.code.count('memory_region_init_io(&s->mr, NULL, &cp_zpd_ops'),
                         1)

    def test_ack_word_exception_reads_zero_and_discards_writes(self) -> None:
        self.assertIn("#define CP_ZPD_ACK_OFF 0x904", self.src)
        self.assertIn("(off & ~3ULL) == CP_ZPD_ACK_OFF ? 0 : s->r[off >> 2]", self.src)
        write = self.src[self.src.index("static void cp_zpd_write("):
                         self.src.index("static const MemoryRegionOps cp_zpd_ops")]
        self.assertIn("if (word == CP_ZPD_ACK_OFF) {", write)
        self.assertIn("return;", write)
        # The discard branch stores nothing: no assignment to s->r inside it.
        branch = write[write.index("if (word == CP_ZPD_ACK_OFF) {"):
                       write.index("if (size != 4) {")]
        self.assertNotIn("s->r[", branch)
        self.assertIn("discarded", branch)

    def test_window_is_default_off_behind_its_own_guard(self) -> None:
        self.assertIn("->zpd_window = false;", self.src)
        self.assertIn('object_class_property_add_bool(oc, "cp-zpd-window"', self.src)
        create = self.src.index("cp_create_zpd(sysmem)")
        guard = self.src.rfind("if (s->zpd_window) {", 0, create)
        self.assertGreater(guard, 0)
        self.assertLess(guard, create)
        # One page, never a wide window.
        defines = self.code[self.code.index("#define CP_ZPD_BASE"):
                            self.code.index("#define CP_DMAC_BASE")]
        self.assertNotIn("0x10000", defines)
        self.assertIn("CP_ZPD_PAGE / 4", self.code)
        self.assertIn('memory_region_init_io(&s->mr, NULL, &cp_zpd_ops, s, '
                      '"cp-zpd-window",\n                          CP_ZPD_PAGE)',
                      self.src)

    def test_comment_cites_the_census_and_the_not_modelled_list(self) -> None:
        self.assertIn("E9260", self.src)
        self.assertIn("PC 0x00774F96", self.src)
        self.assertIn("0xF5801000", self.src)
        self.assertIn("0xF5807000", self.src)
        self.assertIn("0xF5808000..0xF580FFFF", self.src)
        self.assertIn("No 0x10000-wide window and no second page", self.src)


if __name__ == "__main__":
    unittest.main()
