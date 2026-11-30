"""Tests for the opt-in measured AIF/AIC port-family page count (E9257)."""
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

# The measured remaining order of E9237 §8.2 / E9245 §4.
EXPECTED = [
    0xF3C11000, 0xF3822000, 0xF3922000, 0xF3C22000, 0xF3832000,
    0xF3932000, 0xF3C32000, 0xF3580000, 0xF3582000,
]


def machine_opts(cmd: list[str]) -> str:
    return cmd[cmd.index("-M") + 1]


class FamilyOptionTests(unittest.TestCase):
    def test_default_command_is_byte_identical(self) -> None:
        self.assertNotIn("cp-aif-family", machine_opts(cp.build_cmd(Path("/x.bin"), "on")))

    def test_family_is_appended_after_the_two_windows(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True, timer_irq=True,
                           dma_window=True, aif_window=True, aif_window2=True,
                           aif_family=3)
        opts = machine_opts(cmd)
        self.assertTrue(
            opts.endswith(",cp-aif-window=on,cp-aif-window2=on,cp-aif-family=3"), opts)
        # The two existing switches alone never imply a family page.
        with_windows = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                                    timer_irq=True, dma_window=True, aif_window=True,
                                    aif_window2=True)
        self.assertNotIn("cp-aif-family", machine_opts(with_windows))

    def test_family_zero_adds_nothing(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, aif_family=0)
        self.assertNotIn("cp-aif-family", machine_opts(cmd))

    def test_range_is_enforced(self) -> None:
        with self.assertRaises(SystemExit) as e:
            cp.build_cmd(Path("/x.bin"), "on", 4, aif_family=10)
        self.assertIn("0..9", str(e.exception))
        for bad in ("10", "-1"):
            with self.assertRaises(SystemExit):
                cp.main(["x", "--cp-aif-family", bad])


class FamilySummaryTests(unittest.TestCase):
    def test_family_summary_field(self) -> None:
        # run() records the effective family count in summary.json; a stub QEMU
        # is enough because the field is written by run() itself.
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
                             "--no-hmp-sample", "--cp-aif-family", "3"])
            finally:
                cp.QBIN = orig
            data = json.loads((run / "summary.json").read_text())
        self.assertEqual(data["cp_aif_family"], 3)
        self.assertFalse(data["cp_aif_window"])
        self.assertFalse(data["cp_aif_window2"])
        self.assertIn(",cp-aif-family=3", machine_opts(data["command"]))


class MachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")

    def _family_block(self) -> str:
        start = self.src.index("static const hwaddr cp_aif_family_bases[")
        return self.src[start:self.src.index("};", start)]

    def test_page_list_is_exactly_the_nine_measured_addresses(self) -> None:
        self.assertIn("#define CP_AIF_FAMILY_PAGES 9", self.src)
        block = self._family_block()
        found = [int(m, 16) for m in re.findall(r"0x([0-9A-Fa-f]{8})ULL", block)]
        self.assertEqual(found, EXPECTED)
        self.assertEqual(len(found), 9)
        # No address outside the measured order is part of this list.
        self.assertNotIn(0xF3480000, found)
        self.assertNotIn(0xF3411000, found)
        self.assertNotIn(0xF3511000, found)

    def test_pages_are_created_behind_the_count_check(self) -> None:
        self.assertIn("->aif_family = 0;", self.src)
        self.assertIn('object_class_property_add(oc, "cp-aif-family", "uint32"',
                      self.src)
        self.assertIn("cp-aif-family must be 0..%d", self.src)
        loop = self.src.index("for (unsigned i = 0; i < s->aif_family; i++) {")
        create = self.src.index("cp_create_regs(sysmem, name, cp_aif_family_bases[i],")
        self.assertGreater(create, loop)
        # The create uses the loop variable, not a literal or a wide window;
        # the two fixed AIF pages remain the only literal cp-aif regions.
        self.assertNotIn('cp_create_regs(sysmem, "cp-aif-family', self.src)
        self.assertEqual(self.src.count('cp_create_regs(sysmem, "cp-aif'), 2)
        self.assertIn("CP_AIF_PAGE, false);", self.src)

    def test_default_off_and_comment_cite_the_contract(self) -> None:
        self.assertIn("E9237 §8.2", self.src)
        self.assertIn("E9245", self.src)
        self.assertIn("wide AIF window is created", self.src)


if __name__ == "__main__":
    unittest.main()
