"""Tests for the opt-in counted AIC port page family (E9268, E9266, E9265)."""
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

# The measured first-touch order of E9268 §2/§3.1 (E9266 for the first page).
EXPECTED = (
    0xF382E000,
    0xF382F000,
    0xF3858000,
    0xF40A0000,
    0xF3C80000,
)


def machine_opts(cmd: list[str]) -> str:
    return cmd[cmd.index("-M") + 1]


def strip_c_comments(src: str) -> str:
    """Remove /* ... */ and // ... so source pins only see live code."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def strip_c_strings(src: str) -> str:
    """Remove string literals (property descriptions are not regions)."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', src)


class CamtdlPortsOptionTests(unittest.TestCase):
    def test_default_command_is_byte_identical(self) -> None:
        # The option is opt-in: N=0 adds nothing, so every earlier receipt's
        # command stays byte-identical.
        self.assertNotIn("cp-camtdl-ports",
                         machine_opts(cp.build_cmd(Path("/x.bin"), "on")))

    def test_flag_appends_the_machine_option_after_the_tdlaif_window(self) -> None:
        # E9281: the counted cp-tdlaif-ports=N replaces the boolean window and
        # sits between cp-camtdl-window and cp-camtdl-ports.
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True, timer_irq=True,
                           dma_window=True, aif_window=True, aif_window2=True,
                           aif_family=9, f348_window=True, zpd_window=True,
                           camtdl_window=True, tdlaif_ports=2,
                           camtdl_ports=5)
        opts = machine_opts(cmd)
        self.assertTrue(
            opts.endswith(",cp-f348-window=on,cp-zpd-window=on,"
                          "cp-camtdl-window=on,cp-tdlaif-ports=2,"
                          "cp-camtdl-ports=5"), opts)
        # The earlier windows alone never imply any port page.
        without = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                               timer_irq=True, dma_window=True, aif_window=True,
                               aif_window2=True, aif_family=9, f348_window=True,
                               zpd_window=True, camtdl_window=True,
                               tdlaif_ports=2)
        self.assertNotIn("cp-camtdl-ports", machine_opts(without))

    def test_flag_precedes_the_dmac_model(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, camtdl_ports=1,
                           dmac_model=True)
        opts = machine_opts(cmd)
        self.assertIn(",cp-camtdl-ports=1,cp-dmac-model=on", opts)
        self.assertNotIn("cp-zpd-window", opts)
        self.assertNotIn("cp-f348-window", opts)
        self.assertNotIn("cp-camtdl-window", opts)
        self.assertNotIn("cp-tdlaif-window", opts)

    def test_count_is_emitted_for_every_valid_n(self) -> None:
        for n in range(1, 6):
            opts = machine_opts(cp.build_cmd(Path("/x.bin"), "on", 4,
                                             camtdl_ports=n))
            self.assertIn(f",cp-camtdl-ports={n}", opts)

    def test_out_of_range_count_is_refused(self) -> None:
        for n in (-1, 6, 9):
            with self.assertRaises(SystemExit):
                cp.build_cmd(Path("/x.bin"), "on", 4, camtdl_ports=n)


class CamtdlPortsSummaryTests(unittest.TestCase):
    def _run(self, extra: list[str]) -> dict:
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
                             "--no-hmp-sample", *extra])
            finally:
                cp.QBIN = orig
            return json.loads((run / "summary.json").read_text())

    def test_camtdl_ports_summary_field(self) -> None:
        data = self._run(["--cp-camtdl-ports", "3"])
        self.assertEqual(data["cp_camtdl_ports"], 3)
        # E9281: cp_tdlaif_window is gone; the counted field defaults to 0.
        self.assertEqual(data["cp_tdlaif_ports"], 0)
        self.assertFalse(data["cp_camtdl_window"])
        self.assertFalse(data["cp_dmac_model"])
        self.assertIn(",cp-camtdl-ports=3", machine_opts(data["command"]))

    def test_summary_field_defaults_to_zero(self) -> None:
        data = self._run([])
        self.assertEqual(data["cp_camtdl_ports"], 0)
        self.assertNotIn("cp-camtdl-ports", machine_opts(data["command"]))

    def test_out_of_range_count_is_refused_by_the_runner(self) -> None:
        with self.assertRaises(SystemExit):
            self._run(["--cp-camtdl-ports", "6"])


class CamtdlPortsMachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)

    def test_page_order_is_exactly_the_measured_family(self) -> None:
        self.assertIn("#define CP_CAMTDL_PORTS_PAGES 5", self.src)
        self.assertIn("#define CP_CAMTDL_PORTS_PAGE  0x1000", self.src)
        array = re.search(
            r"cp_camtdl_ports_bases\[CP_CAMTDL_PORTS_PAGES\] = \{(.*?)\};",
            self.code, flags=re.S)
        self.assertIsNotNone(array)
        pages = tuple(int(v, 16)
                      for v in re.findall(r"0x([0-9A-Fa-f]{8})ULL", array[1]))
        self.assertEqual(pages, EXPECTED)
        bare = strip_c_strings(self.code)
        # Every live family literal is exactly one of the five measured pages,
        # plus the pre-existing E9237 AIF family page 0xF3822000.
        literals = {int(v, 16)
                    for v in re.findall(r"0x((?:F382|F3858|F40A|F3C8)[0-9A-Fa-f]{3,4})ULL",
                                        bare)}
        self.assertEqual(literals, set(EXPECTED) | {0xF3822000})
        # Exactly one creation site, through the measured array, and no other
        # cp_create_regs call names a family page literally.
        creates = re.findall(r"cp_create_regs\([^;]*\);", self.code)
        for call in creates:
            self.assertNotRegex(call, r"0xF(382|3858|40A0|3C80)", call)
        self.assertEqual(
            self.code.count("cp_create_regs(sysmem, name, cp_camtdl_ports_bases[i],"),
            1)
        self.assertNotIn("cp_camtdl_ports_ops", self.code)
        self.assertNotIn("CP_CAMTDL_PORTS_ACK", self.code)

    def test_count_guard_maps_only_the_first_n(self) -> None:
        loop = self.code.index("for (unsigned i = 0; i < s->camtdl_ports; i++) {")
        create = self.code.index("cp_camtdl_ports_bases[i]", loop)
        self.assertLess(loop, create)
        self.assertIn("i < s->camtdl_ports", self.code)
        self.assertNotIn("i <= s->camtdl_ports", self.code)
        # The count is a validated 0..5 uint32, default 0.
        self.assertIn('"cp-camtdl-ports", "uint32"', self.src)
        self.assertIn("cp-camtdl-ports must be 0..%d", self.src)
        self.assertIn("n > CP_CAMTDL_PORTS_PAGES", self.src)
        self.assertIn("->camtdl_ports = 0;", self.src)
        # One page per increment, never a wide window.
        defines = self.code[self.code.index("#define CP_CAMTDL_PORTS_PAGES"):
                            self.code.index("#define CP_DMAC_BASE")]
        self.assertNotIn("0x10000", defines)
        self.assertNotIn("0x8000", defines)
        self.assertNotIn('"cp-camtdl-ports", 0x10000', self.code)

    def test_other_regions_stay_unmapped(self) -> None:
        # The property description and contract comment name the fail-closed
        # pages; no live code creates or names them.
        for page in ("0xF3A2E000", "0xF3A2F000", "0xF3A58000"):
            self.assertIn(page, self.src)
        bare = strip_c_strings(self.code)
        # E9281: the sibling AIF pages are created by the counted cp-tdlaif-ports
        # loop through its array, never by a literal create call.
        for call in re.findall(r"cp_create_regs\([^;]*\);", bare):
            for page in ("0xF3A2F", "0xF3A580"):
                self.assertNotIn(page, call)
        # The 0xF3A2xxxx literals are the first two counted-family array entries
        # (0xF3A2E000, 0xF3A2F000); 0xF3A58000 lies outside the 0xF3A2 prefix.
        aifs = [int("0xF3A2" + m, 16)
                for m in re.findall(r"0xF3A2([0-9A-Fa-f]{4})", bare)]
        self.assertEqual(aifs, [0xF3A2E000, 0xF3A2F000])
        self.assertNotIn("0xF3A2E000, 0x10000", bare)
        # No alias region for the two dual-role pages and no wide window.
        self.assertNotIn("0xF382E000, 0x200000", bare)

    def test_comment_cites_the_family_census(self) -> None:
        self.assertIn("E9268", self.src)
        self.assertIn("E9266", self.src)
        self.assertIn("E9265 cp-run-212", self.src)
        self.assertIn("0x010E391C", self.src)
        self.assertIn("G1_CAMTDL0_R0/R1", self.src)
        self.assertIn("G4_TDLLV", self.src)
        self.assertIn("AIF_INT_ENABLE", self.src)
        self.assertIn("AIF_INT_STAT2", self.src)
        self.assertIn("AIF_DMA<field>", self.src)
        self.assertIn("PC 0x00B44894", self.src)
        self.assertIn("PC 0x00B4489C", self.src)
        self.assertIn("PC 0x00B448A2", self.src)
        self.assertIn("PC 0x0054017C", self.src)
        self.assertIn("no exception word", self.src)
        # E9281: the 0xF3A2F804 citation was dropped from the machine comments
        # with the old paragraph; the live census cites the same port write
        # at 0xF3A2E804 (E9264 §4.1 group 0).
        self.assertIn("0xF3A2E804", self.src)
        self.assertIn("0x10000-wide", self.src)


if __name__ == "__main__":
    unittest.main()
