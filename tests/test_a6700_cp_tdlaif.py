"""Tests for the opt-in measured TDL::TdlAif group page (E9264, E9263)."""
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

# E9281: the counted cp-tdlaif-ports=N order (E9264 §4.1 page 0, E9277 §6 pages
# 1 and 2). The boolean single-page window of E9264 is gone.
EXPECTED = (
    0xF3A2E000,
    0xF3A2F000,
    0xF3A58000,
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


class TdlaifOptionTests(unittest.TestCase):
    def test_default_command_is_byte_identical(self) -> None:
        # The flag is opt-in: the default machine option carries no tdlaif
        # window, so every earlier receipt's command stays byte-identical.
        self.assertNotIn("cp-tdlaif-window",
                         machine_opts(cp.build_cmd(Path("/x.bin"), "on")))

    # E9281: the boolean cp-tdlaif-window is replaced by cp-tdlaif-ports=N.
    def test_flag_appends_the_machine_option_after_the_camtdl_window(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True, timer_irq=True,
                           dma_window=True, aif_window=True, aif_window2=True,
                           aif_family=9, f348_window=True, zpd_window=True,
                           camtdl_window=True, tdlaif_ports=2)
        opts = machine_opts(cmd)
        self.assertTrue(
            opts.endswith(",cp-f348-window=on,cp-zpd-window=on,"
                          "cp-camtdl-window=on,cp-tdlaif-ports=2"), opts)
        # The earlier windows alone never imply the tdlaif pages.
        without = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                               timer_irq=True, dma_window=True, aif_window=True,
                               aif_window2=True, aif_family=9, f348_window=True,
                               zpd_window=True, camtdl_window=True)
        self.assertNotIn("cp-tdlaif-ports", machine_opts(without))

    def test_flag_precedes_the_dmac_model(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, tdlaif_ports=2,
                           dmac_model=True)
        opts = machine_opts(cmd)
        self.assertIn(",cp-tdlaif-ports=2,cp-dmac-model=on", opts)
        self.assertNotIn("cp-zpd-window", opts)
        self.assertNotIn("cp-f348-window", opts)
        self.assertNotIn("cp-camtdl-window", opts)


class TdlaifSummaryTests(unittest.TestCase):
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

    # E9281: the summary field is cp_tdlaif_ports (count); cp_tdlaif_window is gone.
    def test_tdlaif_summary_field(self) -> None:
        data = self._run(["--cp-tdlaif-ports", "2"])
        self.assertEqual(data["cp_tdlaif_ports"], 2)
        self.assertFalse(data["cp_camtdl_window"])
        self.assertFalse(data["cp_zpd_window"])
        self.assertIn(",cp-tdlaif-ports=2", machine_opts(data["command"]))

    def test_summary_field_defaults_off(self) -> None:
        data = self._run([])
        self.assertEqual(data["cp_tdlaif_ports"], 0)
        self.assertNotIn("cp-tdlaif-ports", machine_opts(data["command"]))


class TdlaifMachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)

    def test_page_is_exactly_the_one_measured_base(self) -> None:
        # E9281: the counted order replaces the single CP_TDLAIF_BASE. Each
        # entry is one 4 KiB plain page; the array is exactly the measured order.
        self.assertIn("#define CP_TDLAIF_PORTS_PAGES 3", self.src)
        self.assertIn("#define CP_TDLAIF_PORTS_PAGE  0x1000", self.src)
        array = re.search(
            r"cp_tdlaif_ports_bases\[CP_TDLAIF_PORTS_PAGES\] = \{(.*?)\};",
            self.code, flags=re.S)
        self.assertIsNotNone(array)
        pages = tuple(int(v, 16)
                      for v in re.findall(r"0x([0-9A-Fa-f]{8})ULL", array[1]))
        self.assertEqual(pages, EXPECTED)
        bare = strip_c_strings(self.code)
        # The only live 0xF3A2xxxx literals are the first two array entries;
        # the third (0xF3A58000) lies outside the 0xF3A2 prefix (E9281).
        literals = [int("0xF3A2" + m, 16)
                    for m in re.findall(r"0xF3A2([0-9A-Fa-f]{4})", bare)]
        self.assertEqual(literals, [0xF3A2E000, 0xF3A2F000])
        creates = re.findall(r"cp_create_regs\([^;]*\);", self.code)
        for call in creates:
            self.assertNotRegex(call, r"0xF3A2[0-9A-Fa-f]{4}", call)
        # Exactly one creation site, through the counted array.
        self.assertEqual(
            self.code.count("cp_create_regs(sysmem, name, cp_tdlaif_ports_bases[i],"),
            1)
        self.assertEqual(bare.count("cp_tdlaif_ports_bases"), 2)
        # The page is plain storage: no dedicated exception device like the
        # ZPD ack page, and no second region for the block.
        self.assertNotIn("cp_tdlaif_ops", self.code)
        self.assertNotIn("CP_TDLAIF_ACK", self.code)

    def test_other_regions_stay_unmapped(self) -> None:
        # The property description and contract comment name the sibling AIF
        # pages and the AIC port pages; the port pages are created by the
        # separate cp-camtdl-ports family. E9281: the sibling AIF pages are now
        # created by the counted cp-tdlaif-ports loop through the array, so the
        # pin is that no literal create call names them.
        self.assertIn("0xF3A2F000", self.src)
        self.assertIn("0xF3A58000", self.src)
        self.assertIn("0xF382E000", self.src)
        self.assertIn("0xF382F000", self.src)
        self.assertIn("0xF3858000", self.src)
        self.assertIn("0xF40A0000", self.src)
        self.assertIn("0xF3C80000", self.src)
        bare = strip_c_strings(self.code)
        for call in re.findall(r"cp_create_regs\([^;]*\);", bare):
            for page in ("0xF3A2F", "0xF3A58"):
                self.assertNotIn(page, call)
        self.assertNotIn("0xF3A2E000, 0x10000", bare)
        self.assertNotIn("0xF3A2FFFFULL", bare)

    def test_window_is_default_off_behind_its_own_guard(self) -> None:
        # E9281: the count defaults to 0 and gates the loop; the boolean
        # cp-tdlaif-window property is gone.
        self.assertIn("->tdlaif_ports = 0;", self.src)
        self.assertIn('object_class_property_add(oc, "cp-tdlaif-ports", "uint32",',
                      self.src)
        self.assertNotIn("cp-tdlaif-window", self.code)
        create = self.src.index("aif_mr[i] = cp_create_regs(sysmem, name, cp_tdlaif_ports_bases[i],")
        guard = self.src.rfind("for (unsigned i = 0; i < s->tdlaif_ports; i++) {", 0, create)
        self.assertGreater(guard, 0)
        self.assertLess(guard, create)
        # One page per increment, never a wide window.
        defines = self.code[self.code.index("#define CP_TDLAIF_PORTS_PAGES"):
                            self.code.index("#define CP_DMAC_BASE")]
        self.assertNotIn("0x10000", defines)
        self.assertIn("CP_TDLAIF_PORTS_PAGE", self.src)
        self.assertNotIn('"cp-tdlaif-ports", 0x10000', self.code)

    def test_comment_cites_the_census_and_the_not_modelled_list(self) -> None:
        self.assertIn("E9264", self.src)
        self.assertIn("E9261 cp-run-192", self.src)
        self.assertIn("N3TDL6TdlAifE", self.src)
        self.assertIn("0x019C9558", self.src)
        self.assertIn("PC 0x0054017C", self.src)
        self.assertIn("PC 0x0054019E", self.src)
        self.assertIn("PC 0x005401C0", self.src)
        self.assertIn("PC 0x005401C4", self.src)
        self.assertIn("no exception word", self.src)
        self.assertIn("0xF3A2F000", self.src)
        self.assertIn("0xF3A58000", self.src)
        self.assertIn("0xF40A0000", self.src)
        self.assertIn("0xF3C80000", self.src)
        self.assertIn("No 0x10000-wide window and", self.src)


if __name__ == "__main__":
    unittest.main()
