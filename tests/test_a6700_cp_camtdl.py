"""Tests for the opt-in measured CamTdl control page (E9262, E9261)."""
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

# The single measured 4 KiB page of the E9262 §4.1 census.
EXPECTED = 0xF3400000


def machine_opts(cmd: list[str]) -> str:
    return cmd[cmd.index("-M") + 1]


def strip_c_comments(src: str) -> str:
    """Remove /* ... */ and // ... so source pins only see live code."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def strip_c_strings(src: str) -> str:
    """Remove string literals (property descriptions are not regions)."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', src)


class CamtdlOptionTests(unittest.TestCase):
    def test_default_command_is_byte_identical(self) -> None:
        # The flag is opt-in: the default machine option carries no camtdl
        # window, so every earlier receipt's command stays byte-identical.
        self.assertNotIn("cp-camtdl-window",
                         machine_opts(cp.build_cmd(Path("/x.bin"), "on")))

    def test_flag_appends_the_machine_option_after_the_zpd_window(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True, timer_irq=True,
                           dma_window=True, aif_window=True, aif_window2=True,
                           aif_family=9, f348_window=True, zpd_window=True,
                           camtdl_window=True)
        opts = machine_opts(cmd)
        self.assertTrue(
            opts.endswith(",cp-f348-window=on,cp-zpd-window=on,"
                          "cp-camtdl-window=on"), opts)
        # The f348 and zpd switches alone never imply the camtdl window.
        without = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                               timer_irq=True, dma_window=True, aif_window=True,
                               aif_window2=True, aif_family=9, f348_window=True,
                               zpd_window=True)
        self.assertNotIn("cp-camtdl-window", machine_opts(without))

    def test_flag_precedes_the_dmac_model(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, camtdl_window=True,
                           dmac_model=True)
        opts = machine_opts(cmd)
        self.assertIn(",cp-camtdl-window=on,cp-dmac-model=on", opts)
        self.assertNotIn("cp-zpd-window", opts)
        self.assertNotIn("cp-f348-window", opts)


class CamtdlSummaryTests(unittest.TestCase):
    def test_camtdl_summary_field(self) -> None:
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
                             "--no-hmp-sample", "--cp-camtdl-window"])
            finally:
                cp.QBIN = orig
            data = json.loads((run / "summary.json").read_text())
        self.assertTrue(data["cp_camtdl_window"])
        self.assertFalse(data["cp_zpd_window"])
        self.assertFalse(data["cp_f348_window"])
        self.assertIn(",cp-camtdl-window=on", machine_opts(data["command"]))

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
        self.assertFalse(data["cp_camtdl_window"])
        self.assertNotIn("cp-camtdl-window", machine_opts(data["command"]))


class CamtdlMachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)

    def test_page_is_exactly_the_one_measured_base(self) -> None:
        self.assertIn("#define CP_CAMTDL_BASE 0xF3400000ULL", self.src)
        self.assertIn("#define CP_CAMTDL_PAGE 0x1000", self.src)
        bare = strip_c_strings(self.code)
        # Every live 0xF340xxxx literal is exactly the one measured base: no
        # 0xF3401000, no 0xF3402000 and nothing else in the block.
        literals = [int(m, 16) for m in re.findall(r"0xF340([0-9A-Fa-f]{4})", bare)]
        self.assertEqual([0xF3400000 + v for v in literals], [EXPECTED])
        creates = re.findall(r"cp_create_regs\([^;]*\);", self.code)
        for call in creates:
            self.assertNotRegex(call, r"0xF340[0-9A-Fa-f]{4}", call)
        # Exactly one creation site, through the measured defines.
        self.assertEqual(
            self.code.count('cp_create_regs(sysmem, "cp-camtdl-window", '
                            'CP_CAMTDL_BASE, CP_CAMTDL_PAGE,'), 1)
        self.assertEqual(bare.count("CP_CAMTDL_BASE"), 2)
        # The page is plain storage: no dedicated exception device like the
        # ZPD ack page, and no second region for the block.
        self.assertNotIn("cp_camtdl_ops", self.code)
        self.assertNotIn("CP_CAMTDL_ACK", self.code)

    def test_other_f340_pages_stay_unmapped(self) -> None:
        # The property description names the fail-closed pages; no live code
        # creates them.
        self.assertIn("0xF3401000", self.src)
        self.assertIn("0xF3402000", self.src)
        self.assertIn("0xF3403000..0xF340FFFF", self.src)
        bare = strip_c_strings(self.code)
        for page in ("0xF3401", "0xF3402", "0xF3403"):
            self.assertNotIn(page, bare)
        self.assertNotIn("0xF3400000, 0x10000", bare)
        self.assertNotIn("0xF340FFFFULL", bare)

    def test_window_is_default_off_behind_its_own_guard(self) -> None:
        self.assertIn("->camtdl_window = false;", self.src)
        self.assertIn('object_class_property_add_bool(oc, "cp-camtdl-window"',
                      self.src)
        create = self.src.index('cp_create_regs(sysmem, "cp-camtdl-window"')
        guard = self.src.rfind("if (s->camtdl_window) {", 0, create)
        self.assertGreater(guard, 0)
        self.assertLess(guard, create)
        # One page, never a wide window.
        defines = self.code[self.code.index("#define CP_CAMTDL_BASE"):
                            self.code.index("#define CP_DMAC_BASE")]
        self.assertNotIn("0x10000", defines)
        self.assertIn("CP_CAMTDL_PAGE", self.src)
        self.assertNotIn('"cp-camtdl-window", 0x10000', self.code)

    def test_comment_cites_the_census_and_the_not_modelled_list(self) -> None:
        self.assertIn("E9262", self.src)
        self.assertIn("E9261 cp-run-192", self.src)
        self.assertIn("N6Camera7CamCore6CamTdlE", self.src)
        self.assertIn("PC 0x0076DC24", self.src)
        self.assertIn("PC 0x0076DE80", self.src)
        self.assertIn("no exception word", self.src)
        self.assertIn("0xF3403000..0xF340FFFF", self.src)
        self.assertIn("0xF3A2xxxx", self.src)
        self.assertIn("No 0x10000-wide window and no second page", self.src)


if __name__ == "__main__":
    unittest.main()
