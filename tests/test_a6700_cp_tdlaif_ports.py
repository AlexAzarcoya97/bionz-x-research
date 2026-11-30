"""Tests for the counted TDL group AIF family and the AIF/AIC pair coupling.

E9277 section 6 replaces the one-page boolean ``cp-tdlaif-window`` with the
counted ``cp-tdlaif-ports=N`` (0..3) family over the measured group order
``0xF3A2E000``, ``0xF3A2F000``, ``0xF3A58000`` (E9264, E9277 section 2). E9277
section 5 generalises the E9278 pair-0 coupling to groups 0..2: when both
counts cover a group, the AIF page and the AIC port page are ONE storage behind
two views (E9272 section 2.3, [I]), never two independent 4 KiB storages.

The alias behaviour itself needs a running guest, so those tests are source
pins; the two QEMU receipts are in docs/evidence/9281-a6700-cp-tdlaif-family.md.
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path

from tools.research import a6700_cp_run as cp

ROOT = Path(__file__).resolve().parents[1]
MACHINE = ROOT / "emulators/qemu-a6700/hw/arm/sony-a6700-cp.c"
RUNNER = ROOT / "tools/research/a6700_cp_run.py"

# The measured group order of E9264 section 2 / E9277 section 2.
EXPECTED = (
    0xF3A2E000,
    0xF3A2F000,
    0xF3A58000,
)
# The AIC port page of the same group, from the E9268 section 2 order.
PAIRS = {
    0xF3A2E000: 0xF382E000,
    0xF3A2F000: 0xF382F000,
    0xF3A58000: 0xF3858000,
}
PAIR_DELTA = 0x200000


def machine_opts(cmd: list[str]) -> str:
    return cmd[cmd.index("-M") + 1]


def strip_c_comments(src: str) -> str:
    """Remove /* ... */ and // ... so source pins only see live code."""
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", src)


def strip_c_strings(src: str) -> str:
    """Remove string literals (property descriptions are not regions)."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', src)


def array_values(code: str, name: str) -> tuple[int, ...]:
    match = re.search(rf"{name}\[[A-Z_]+\] = \{{(.*?)\}};", code, flags=re.S)
    if match is None:
        raise AssertionError(f"{name} array not found")
    return tuple(int(v, 16) for v in re.findall(r"0x([0-9A-Fa-f]{8})ULL",
                                               match.group(1)))


class TdlaifPortsOptionTests(unittest.TestCase):
    def test_default_command_is_byte_identical(self) -> None:
        # N=0 adds no option, so every earlier receipt's command stays
        # byte-identical; the old boolean property is gone, not renamed on the
        # command line.
        opts = machine_opts(cp.build_cmd(Path("/x.bin"), "on"))
        self.assertNotIn("cp-tdlaif-ports", opts)
        self.assertNotIn("cp-tdlaif-window", opts)

    def test_count_is_emitted_for_every_valid_n(self) -> None:
        for n in range(1, 4):
            opts = machine_opts(cp.build_cmd(Path("/x.bin"), "on", 4,
                                             tdlaif_ports=n))
            self.assertIn(f",cp-tdlaif-ports={n}", opts)
            self.assertNotIn("cp-tdlaif-window", opts)

    def test_option_sits_between_the_camtdl_window_and_the_port_count(self) -> None:
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                           timer_irq=True, dma_window=True, aif_window=True,
                           aif_window2=True, aif_family=9, f348_window=True,
                           zpd_window=True, camtdl_window=True,
                           tdlaif_ports=2, camtdl_ports=1)
        opts = machine_opts(cmd)
        self.assertTrue(
            opts.endswith(",cp-camtdl-window=on,cp-tdlaif-ports=2,"
                          "cp-camtdl-ports=1"), opts)
        # The earlier windows never imply an AIF page.
        without = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                               timer_irq=True, dma_window=True, aif_window=True,
                               aif_window2=True, aif_family=9, f348_window=True,
                               zpd_window=True, camtdl_window=True)
        self.assertNotIn("cp-tdlaif-ports", machine_opts(without))

    def test_option_precedes_the_dmac_model(self) -> None:
        opts = machine_opts(cp.build_cmd(Path("/x.bin"), "on", 4,
                                         tdlaif_ports=3, dmac_model=True))
        self.assertIn(",cp-tdlaif-ports=3,cp-dmac-model=on", opts)

    def test_out_of_range_count_is_refused(self) -> None:
        for n in (-1, 4, 9):
            with self.assertRaises(SystemExit):
                cp.build_cmd(Path("/x.bin"), "on", 4, tdlaif_ports=n)

    def test_cli_has_the_counted_flag_and_not_the_boolean(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cp.main(["run", "--cp-tdlaif-window"])
        with self.assertRaises(SystemExit):
            cp.build_cmd(Path("/x.bin"), "on", 4, tdlaif_ports=4)


class TdlaifPortsSummaryTests(unittest.TestCase):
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

    def test_summary_field_records_the_count(self) -> None:
        data = self._run(["--cp-tdlaif-ports", "2"])
        self.assertEqual(data["cp_tdlaif_ports"], 2)
        self.assertFalse(data["cp_camtdl_window"])
        self.assertNotIn("cp_tdlaif_window", data)
        self.assertIn(",cp-tdlaif-ports=2", machine_opts(data["command"]))

    def test_summary_field_defaults_to_zero(self) -> None:
        data = self._run([])
        self.assertEqual(data["cp_tdlaif_ports"], 0)
        self.assertNotIn("cp-tdlaif-ports", machine_opts(data["command"]))
        self.assertNotIn("cp-tdlaif-window", machine_opts(data["command"]))

    def test_out_of_range_count_is_refused_by_the_runner(self) -> None:
        for n in ("4", "9"):
            with self.assertRaises(SystemExit):
                self._run(["--cp-tdlaif-ports", n])


class TdlaifPortsMachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)

    def test_page_order_is_exactly_the_measured_groups(self) -> None:
        self.assertIn("#define CP_TDLAIF_PORTS_PAGES 3", self.src)
        self.assertIn("#define CP_TDLAIF_PORTS_PAGE  0x1000", self.src)
        pages = array_values(self.code, "cp_tdlaif_ports_bases")
        self.assertEqual(pages, EXPECTED)
        # Exact order: group 0, group 1, group 2 (not sorted, not by address).
        self.assertEqual(list(pages), list(EXPECTED))

    def test_count_guard_maps_only_the_first_n(self) -> None:
        loop = self.code.index("for (unsigned i = 0; i < s->tdlaif_ports; i++) {")
        create = self.code.index("cp_tdlaif_ports_bases[i]", loop)
        self.assertLess(loop, create)
        self.assertIn("i < s->tdlaif_ports", self.code)
        self.assertNotIn("i <= s->tdlaif_ports", self.code)
        # One creation site, one page per increment, through the measured array.
        self.assertEqual(
            self.code.count("cp_create_regs(sysmem, name, cp_tdlaif_ports_bases[i],"),
            1)
        creates = re.findall(r"cp_create_regs\([^;]*\);", self.code)
        for call in creates:
            self.assertNotRegex(call, r"0xF3A2[0-9A-Fa-f]{4}", call)
        # A validated 0..3 uint32, default 0.
        self.assertIn('"cp-tdlaif-ports", "uint32"', self.src)
        self.assertIn("cp-tdlaif-ports must be 0..%d", self.src)
        self.assertIn("n > CP_TDLAIF_PORTS_PAGES", self.src)
        self.assertIn("->tdlaif_ports = 0;", self.src)
        defines = self.code[self.code.index("#define CP_TDLAIF_PORTS_PAGES"):
                            self.code.index("#define CP_CAMTDL_PORTS_PAGES")]
        self.assertNotIn("0x10000", defines)
        self.assertNotIn("0x8000", defines)

    def test_boolean_property_is_removed_cleanly(self) -> None:
        # The superseded one-page boolean is not kept as a second property or a
        # hidden alias, in the machine or in the runner.
        for gone in ("cp-tdlaif-window", "tdlaif_window", "CP_TDLAIF_BASE",
                     "CP_TDLAIF_PAGE"):
            self.assertNotIn(gone, self.src)
        runner = RUNNER.read_text(encoding="utf-8")
        for gone in ("cp-tdlaif-window", "cp_tdlaif_window", "tdlaif_window"):
            self.assertNotIn(gone, runner)

    def test_plain_page_is_created_behind_its_own_count(self) -> None:
        create = self.code.index("aif_mr[i] = cp_create_regs(")
        loop = self.code.rindex("for (unsigned i = 0; i < s->tdlaif_ports; i++) {",
                                0, create)
        self.assertLess(loop, create)
        # Plain CpRegs storage, no dedicated exception device.
        self.assertNotIn("cp_tdlaif_ports_ops", self.code)
        self.assertNotIn("CP_TDLAIF_PORTS_ACK", self.code)


class AliasPairingSourceTests(unittest.TestCase):
    """The E9277 section 5 pair rule, as pinned source structure."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.code = strip_c_comments(cls.src)
        cls.loop = cls.code.index("for (unsigned i = 0; i < s->camtdl_ports; i++) {")

    def test_pairs_are_matched_by_group_index(self) -> None:
        aif = array_values(self.code, "cp_tdlaif_ports_bases")
        aic = array_values(self.code, "cp_camtdl_ports_bases")
        self.assertEqual(len(aif), 3)
        self.assertGreaterEqual(len(aic), 3)
        # Pair i is (AIF[i], AIC[i]): the three groups differ by the measured
        # 0x200000 aperture, including group 2 whose AIF base is not +0x1000 of
        # group 1 (it is +0x29000, i.e. +0x2A000 of group 0) but whose AIC page
        # is still index 2.
        for i, page in enumerate(aif):
            self.assertEqual(PAIRS[page], aic[i])
            self.assertEqual(page - aic[i], PAIR_DELTA)
        self.assertEqual(aif[1] - aif[0], 0x1000)
        self.assertEqual(aif[2] - aif[1], 0x29000)
        self.assertEqual(aif[2] - aif[0], 0x2A000)

    def test_one_storage_per_pair_and_one_alias_call_site(self) -> None:
        # The AIF storage is assigned once, in the tdlaif loop; the AIC view is
        # the single cp_alias_regs call site of the whole machine.
        self.assertEqual(self.code.count("aif_mr[i] ="), 1)
        self.assertEqual(self.code.count("cp_alias_regs(sysmem,"), 1)
        self.assertEqual(self.code.count("memory_region_init_alias("), 3)

    def test_alias_requires_both_counts(self) -> None:
        guard = self.code.index("if (i < CP_TDLAIF_PORTS_PAGES && aif_mr[i]) {",
                                self.loop)
        self.assertIn("i < s->camtdl_ports", self.code[self.loop:self.code.index(
            "if (i < CP_TDLAIF_PORTS_PAGES && aif_mr[i]) {")])
        alias = self.code.index("cp_alias_regs(sysmem, name, cp_camtdl_ports_bases[i],",
                                self.loop)
        cont = self.code.index("continue;", guard)
        self.assertLess(self.loop, guard)
        self.assertLess(guard, alias)
        self.assertLess(alias, cont)
        self.assertIn("aif_mr[i],\n                          CP_TDLAIF_PORTS_PAGE);",
                      self.code)

    def test_covered_pair_is_never_a_second_storage(self) -> None:
        # The continue skips the independent page creation, so a pair whose AIF
        # page is on never gets a second storage.
        cont = self.code.index("continue;",
                               self.code.index("if (i < CP_TDLAIF_PORTS_PAGES && "
                                               "aif_mr[i]) {"))
        create = self.code.index("cp_create_regs(sysmem, name, cp_camtdl_ports_bases[i],",
                                 self.loop)
        self.assertLess(cont, create)
        # The single-storage decision is made from the two counts, not from
        # creation order: no special case on a single index.
        self.assertNotIn("i == 0 &&", self.code)
        self.assertNotIn("i == 0 ||", self.code)

    def test_alias_is_created_after_its_storage(self) -> None:
        storage = self.code.index("aif_mr[i] = cp_create_regs(")
        alias = self.code.index("cp_alias_regs(sysmem,")
        self.assertLess(storage, alias)
        # The alias view has no size or base of its own.
        self.assertNotIn("0x200000,", self.code)
        self.assertNotIn("cp_camtdl_ports_bases[i], 0x200000", self.code)

    def test_comment_labels_the_alias_as_inference(self) -> None:
        for text in ("E9272 §2.3", "E9277 §5", "one storage, two views"):
            self.assertIn(text, self.src)
        self.assertNotIn("hardware-proven", self.src)


if __name__ == "__main__":
    unittest.main()
