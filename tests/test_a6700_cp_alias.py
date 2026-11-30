"""Tests for the coupled AIF/CAMTDL0 aliased view (E9272 [I], E9264, E9268).

The TDL::TdlAif page 0xF3A2E000 and the CAMTDL0 port page 0xF382E000 are one
register file behind two apertures (E9272 section 2.3, [I]). When both windows
are enabled the model must hold ONE storage, mapped at both addresses through a
QEMU alias, never two independent 4 KiB storages.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tools.research import a6700_cp_run as cp

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700-cp.c"

AIF_VIEW = 0xF3A2E000
PORT_VIEW = 0xF382E000


def machine_opts(cmd: list[str]) -> str:
    return cmd[cmd.index("-M") + 1]


def strip_c_comments(src: str) -> str:
    """Remove /* ... */ and // ... so source pins only see live code."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def function_body(code: str, header: str) -> str:
    """Return the text of the C function whose signature line starts with header."""
    start = code.index(header)
    brace = code.index("{", start)
    depth = 0
    for i in range(brace, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
    raise AssertionError(f"unterminated body for {header}")


class AliasOptionTests(unittest.TestCase):
    def test_default_command_stays_free_of_both_windows(self) -> None:
        opts = machine_opts(cp.build_cmd(Path("/x.bin"), "on"))
        self.assertNotIn("cp-tdlaif-window", opts)
        self.assertNotIn("cp-camtdl-ports", opts)

    # E9281: the boolean cp-tdlaif-window is replaced by the counted
    # cp-tdlaif-ports=N; the pins below use the count (2 = the measured pairs 0..1).
    def test_both_flags_emit_both_machine_options(self) -> None:
        # The coupling is a machine-side decision: the runner passes the two
        # existing options unchanged, in the existing order.
        opts = machine_opts(cp.build_cmd(Path("/x.bin"), "on", 4,
                                         tdlaif_ports=2, camtdl_ports=1))
        self.assertTrue(opts.endswith(",cp-tdlaif-ports=2,cp-camtdl-ports=1"),
                        opts)

    def test_each_flag_alone_is_unchanged(self) -> None:
        only_tdl = machine_opts(cp.build_cmd(Path("/x.bin"), "on", 4,
                                             tdlaif_ports=2))
        only_port = machine_opts(cp.build_cmd(Path("/x.bin"), "on", 4,
                                              camtdl_ports=1))
        self.assertIn(",cp-tdlaif-ports=2", only_tdl)
        self.assertNotIn("cp-camtdl-ports", only_tdl)
        self.assertIn(",cp-camtdl-ports=1", only_port)
        self.assertNotIn("cp-tdlaif-ports", only_port)


class AliasMachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)

    def test_create_regs_returns_the_one_storage(self) -> None:
        self.assertIn("static MemoryRegion *cp_create_regs(", self.code)
        body = function_body(self.code, "static MemoryRegion *cp_create_regs(")
        self.assertEqual(body.count("memory_region_init_io("), 1)
        self.assertEqual(body.count("g_new0(uint32_t"), 1)
        self.assertIn("return &s->mr;", body)

    def test_alias_helper_creates_no_storage(self) -> None:
        body = function_body(self.code, "static void cp_alias_regs(")
        self.assertIn("memory_region_init_alias(alias, NULL, name, orig, 0, size);",
                      body)
        self.assertIn("memory_region_add_subregion_overlap(sysmem, base, alias, 1);",
                      body)
        # One storage: the helper never allocates register words or an ops
        # table, so the second view cannot be a second register file.
        self.assertNotIn("memory_region_init_io", body)
        self.assertNotIn("g_new0(uint32_t", body)
        self.assertNotIn("cp_regs_ops", body)
        self.assertNotIn("CpRegs", body)

    def test_one_storage_for_the_aif_page(self) -> None:
        # E9281: each counted AIF page is created exactly once, through the
        # aif_mr[i] pointer of the cp-tdlaif-ports loop.
        self.assertEqual(
            self.code.count("cp_create_regs(sysmem, name, cp_tdlaif_ports_bases[i],"), 1)
        self.assertIn("MemoryRegion *aif_mr[CP_TDLAIF_PORTS_PAGES] = { 0 };", self.code)
        self.assertIn("aif_mr[i] = cp_create_regs(sysmem, name, cp_tdlaif_ports_bases[i],",
                      self.code)

    def test_port_page_zero_is_an_alias_only_when_both_are_on(self) -> None:
        # E9281: the pair is matched by group index (i < CP_TDLAIF_PORTS_PAGES),
        # not by a fixed page 0 test.
        loop = self.code.index("for (unsigned i = 0; i < s->camtdl_ports; i++) {")
        guard = self.code.index("if (i < CP_TDLAIF_PORTS_PAGES && aif_mr[i]) {", loop)
        alias = self.code.index("cp_alias_regs(sysmem, name, cp_camtdl_ports_bases[i],",
                                loop)
        cont = self.code.index("continue;", guard)
        create = self.code.index("cp_create_regs(sysmem, name, cp_camtdl_ports_bases[i],",
                                 loop)
        self.assertLess(loop, guard)
        self.assertLess(guard, alias)
        self.assertLess(alias, cont)
        # The continue skips the independent creation, so the AIC page of a
        # covered pair is never a second storage when the AIF page is also on.
        self.assertLess(cont, create)
        self.assertIsNotNone(re.search(
            r"cp_camtdl_ports_bases\[i\],\s*aif_mr\[i\],\s*CP_TDLAIF_PORTS_PAGE\);",
            self.code))

    def test_alias_is_created_after_its_storage(self) -> None:
        # E9281: the storage is the aif_mr[i] assignment of the counted loop.
        storage = self.code.index("aif_mr[i] = cp_create_regs(sysmem, name,")
        alias = self.code.index("cp_alias_regs(sysmem,")
        self.assertLess(storage, alias)

    def test_alias_view_has_no_own_size_or_base(self) -> None:
        # Both views are one page at offset 0 of the one storage (E9281: the
        # counted family's page define replaces CP_TDLAIF_PAGE).
        self.assertIn("#define CP_TDLAIF_PORTS_PAGE  0x1000", self.src)
        self.assertIn("#define CP_CAMTDL_PORTS_PAGE  0x1000", self.src)
        self.assertNotIn("0x200000, 0x1000", self.code)
        self.assertNotIn("0xF382E000, 0x200000", self.code)
        self.assertNotIn("0xF3A2E000, 0x200000", self.code)

    def test_only_the_two_measured_views_are_coupled(self) -> None:
        # No other pair is aliased: the alias helper is called from exactly one
        # site, and no other page family gains a second view.
        self.assertEqual(self.code.count("cp_alias_regs(sysmem,"), 1)
        # Three alias constructors exist: the helper here plus the two
        # pre-existing ones (cp.pcie-ep-alias and cp.dram-alias).
        self.assertEqual(self.code.count("memory_region_init_alias("), 3)

    def test_comments_record_the_inference_not_a_hardware_proof(self) -> None:
        self.assertIn("E9272 [I]", self.src)
        self.assertIn("one storage, two views", self.src)
        self.assertIn("one storage behind two views", self.src)
        self.assertNotIn("hardware-proven", self.src)


if __name__ == "__main__":
    unittest.main()
