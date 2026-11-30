"""Tests for the canonical a6700 address map.

Run only this module:

    python -m unittest tests.test_a6700_address_map -q
"""
import unittest

from tools.research import a6700_address_map as m


class TableTests(unittest.TestCase):
    def test_table_covers_known_programs(self):
        self.assertEqual(set(m.PROGRAMS), set(m.PROGRAM_ORDER))
        for name in m.PROGRAM_ORDER:
            with self.subTest(program=name):
                prog = m.PROGRAMS[name]
                self.assertEqual(prog.name, name)
                self.assertIn(prog.kind, ("elf32", "elf64", "flat"))
                self.assertTrue(prog.path)
                self.assertGreaterEqual(prog.ghidra_port, 1)
                for source in (prog.source_image_base, prog.source_elf_slide,
                               prog.source_file_slide):
                    self.assertRegex(source, r"^\[(O|A)\]")

    def test_flat_rows_are_identity_elf_slide(self):
        for name in ("cpapp-b.bin", "loader_spi.bin", "mini_ldr.bin",
                     "DGU.bin_", "vmlinux.bin"):
            with self.subTest(program=name):
                self.assertEqual(m.PROGRAMS[name].elf_va_to_ghidra, 0)


class ExactConversionTests(unittest.TestCase):
    def test_appfw_text(self):
        self.assertEqual(m.ghidra_from_elf_va("appFw.so", 0x176D090), 0x186D090)
        self.assertEqual(m.ghidra_from_file_offset("appFw.so", 0x176D090),
                         0x186D090)

    def test_appfw_rw_segment_uses_second_gap(self):
        # .data.rel.ro: file 0x448a430 -> VMA 0x449a430 -> Ghidra 0x459a430.
        self.assertEqual(m.ghidra_from_file_offset("appFw.so", 0x448A430),
                         0x459A430)
        self.assertEqual(m.file_offset_from_ghidra("appFw.so", 0x459A430),
                         0x448A430)

    def test_libobj_text(self):
        self.assertEqual(m.ghidra_from_elf_va("libObj.so", 0x600B0), 0x1600B0)
        self.assertEqual(m.ghidra_from_file_offset("libObj.so", 0x600B0), 0x1600B0)

    def test_module_text(self):
        self.assertEqual(m.ghidra_from_elf_va("dmm.ko", 0x0), 0x100028)
        self.assertEqual(m.ghidra_from_elf_va("dmm.ko", 0xF18), 0x100F40)
        self.assertEqual(m.ghidra_from_file_offset("dmm.ko", 0x68), 0x100028)
        self.assertEqual(m.ghidra_from_file_offset("dmm.ko", 0xC6A0), 0x10C660)

    def test_im_elf_text(self):
        self.assertEqual(m.ghidra_from_elf_va("im.elf", 0x402490), 0x402490)
        self.assertEqual(m.ghidra_from_file_offset("im.elf", 0x2490), 0x402490)
        self.assertEqual(m.ghidra_from_file_offset("im.elf", 0x0), 0x400000)

    def test_cpapp_flat_slide(self):
        self.assertEqual(m.ghidra_from_file_offset("cpapp-b.bin", 0x66C4BC),
                         0x7744BC)
        self.assertEqual(m.file_offset_from_ghidra("cpapp-b.bin", 0x7744BC),
                         0x66C4BC)
        self.assertEqual(m.ghidra_from_elf_va("cpapp-b.bin", 0x7744BC), 0x7744BC)

    def test_loader_slide_is_zero(self):
        for name in ("loader_spi.bin", "mini_ldr.bin", "DGU.bin_"):
            with self.subTest(program=name):
                self.assertEqual(m.PROGRAMS[name].file_offset_to_ghidra, 0)
                self.assertEqual(m.ghidra_from_file_offset(name, 0x1234), 0x1234)
                self.assertEqual(m.file_offset_from_ghidra(name, 0x1234), 0x1234)

    def test_kallsyms_elf(self):
        base = 0xFFFFFF8008080000
        self.assertEqual(m.ghidra_from_elf_va("vmlinux-kallsyms.elf", base), base)
        self.assertEqual(
            m.ghidra_from_file_offset("vmlinux-kallsyms.elf", 0x1C0), base)
        self.assertEqual(m.file_offset_from_ghidra("vmlinux-kallsyms.elf", base),
                         0x1C0)

    def test_raw_vmlinux_is_raw_offset(self):
        self.assertEqual(m.PROGRAMS["vmlinux.bin"].file_offset_to_ghidra, 0)
        self.assertEqual(m.ghidra_from_file_offset("vmlinux.bin", 0x2B92F0),
                         0x2B92F0)

    def test_flat_out_of_range_refused(self):
        size = m.PROGRAMS["cpapp-b.bin"].image_size
        with self.assertRaises(m.AddressError):
            m.ghidra_from_file_offset("cpapp-b.bin", size)
        with self.assertRaises(m.AddressError):
            m.file_offset_from_ghidra("cpapp-b.bin", 0x108000 + size)

    def test_module_text_range_refused(self):
        with self.assertRaises(m.AddressError):
            m.ghidra_from_elf_va("dmm.ko", 0xC2D8)


class AppFwSlideDistinctionTests(unittest.TestCase):
    """appFw .text uses +0x100000; +0x100028 is the ET_REL module rule."""

    def test_appfw_never_uses_the_module_0x28(self):
        prog = m.PROGRAMS["appFw.so"]
        self.assertEqual(prog.elf_va_to_ghidra, 0x100000)
        self.assertNotEqual(prog.elf_va_to_ghidra, 0x100028)
        converted = m.ghidra_from_elf_va(prog, 0x176D090)
        self.assertEqual(converted, 0x186D090)
        self.assertNotEqual(converted, 0x176D090 + 0x100028)

    def test_module_0x28_is_the_text_packing_gap(self):
        prog = m.PROGRAMS["dmm.ko"]
        self.assertEqual(prog.elf_va_to_ghidra, 0x100028)
        self.assertEqual(prog.file_offset_to_ghidra, 0xFFFC0)
        self.assertEqual(prog.text_file_offset, 0x68)
        # .text file offset 0x68 sits 0x28 below the text VA slide.
        self.assertEqual(prog.elf_va_to_ghidra - prog.file_offset_to_ghidra,
                         0x68)
        self.assertEqual(m.ghidra_from_file_offset(prog, 0x68), 0x100028)


class AvCamFlatTests(unittest.TestCase):
    """av-cam ELF wrappers around the flat run input av-cam.bin.

    Facts measured 2026-11-30 (live Ghidra reads plus the ELF headers):
    v2 maps flat offset f at base + f; v1 maps it at base + 0x78 + f and does
    not map the last 0x78 flat bytes.
    """

    BASE = 0xFFFFFFC001000000
    V1 = "av-cam-a6700.elf"
    V2 = "av-cam-a6700-v2.elf"

    def test_table_rows(self):
        for name in (self.V1, self.V2):
            with self.subTest(program=name):
                prog = m.PROGRAMS[name]
                self.assertEqual(prog.kind, "elf64")
                self.assertEqual(prog.ghidra_project, "a6700-headless")
                self.assertEqual(prog.ghidra_port, 8089)
                self.assertEqual(prog.ghidra_image_base, self.BASE)
                self.assertEqual(prog.elf_va_to_ghidra, 0)
                self.assertTrue(prog.source_image_base.startswith("[O]"))
        self.assertEqual(m.PROGRAMS[self.V1].file_offset_to_ghidra, self.BASE)
        self.assertEqual(m.PROGRAMS[self.V2].file_offset_to_ghidra,
                         self.BASE - 0x1000)

    def test_v2_is_flat_at_base(self):
        self.assertEqual(m.ghidra_from_flat_offset(self.V2, 0), self.BASE)
        self.assertEqual(m.ghidra_from_flat_offset(self.V2, 0xA8),
                         self.BASE + 0xA8)
        self.assertEqual(m.ghidra_from_flat_offset(self.V2, m.AVCAM_FLAT_SIZE - 1),
                         self.BASE + m.AVCAM_FLAT_SIZE - 1)
        # Flat 0x30C380 is the mangled-name string; Ghidra shows it at base+0x30c380.
        self.assertEqual(m.ghidra_from_flat_offset(self.V2, 0x30C380),
                         0xFFFFFFC00130C380)
        self.assertEqual(m.flat_offset_from_ghidra(self.V2, 0xFFFFFFC00130C380),
                         0x30C380)
        # ELF file offset 0x1000 is the flat start in v2.
        self.assertEqual(m.file_offset_from_ghidra(self.V2, self.BASE), 0x1000)
        with self.assertRaises(m.AddressError):
            m.ghidra_from_file_offset(self.V2, 0x0)  # ELF header is not loaded

    def test_v1_is_flat_after_0x78_header(self):
        self.assertEqual(m.ghidra_from_flat_offset(self.V1, 0), self.BASE + 0x78)
        self.assertEqual(m.ghidra_from_flat_offset(self.V1, 0x8), self.BASE + 0x80)
        self.assertEqual(m.ghidra_from_flat_offset(self.V1, 0x30C380),
                         0xFFFFFFC00130C3F8)
        self.assertEqual(m.flat_offset_from_ghidra(self.V1, 0xFFFFFFC00130C3F8),
                         0x30C380)
        # The ELF header itself is at base, not at the flat start.
        self.assertEqual(m.file_offset_from_ghidra(self.V1, self.BASE), 0)
        self.assertEqual(m.ghidra_from_file_offset(self.V1, 0x0), self.BASE)

    def test_v1_refuses_unmapped_flat_tail(self):
        # Flat bytes 0xd2a6f0.. are past the PT_LOAD in v1 (120 bytes).
        with self.assertRaises(m.AddressError):
            m.ghidra_from_flat_offset(self.V1, m.AVCAM_FLAT_SIZE - 1)
        self.assertEqual(m.ghidra_from_flat_offset(self.V1, 0xD2A6EF),
                         self.BASE + 0x78 + 0xD2A6EF)

    def test_flat_round_trips(self):
        for name in (self.V1, self.V2):
            for offset in (0x0, 0x8, 0xA8, 0x30C380, m.AVCAM_FLAT_SIZE - 0x1000):
                with self.subTest(program=name, offset=hex(offset)):
                    addr = m.ghidra_from_flat_offset(name, offset)
                    self.assertEqual(m.flat_offset_from_ghidra(name, addr), offset)

    def test_flat_out_of_range_refused(self):
        for name in (self.V1, self.V2):
            with self.subTest(program=name):
                with self.assertRaises(m.AddressError):
                    m.ghidra_from_flat_offset(name, m.AVCAM_FLAT_SIZE)
                with self.assertRaises(m.AddressError):
                    m.ghidra_from_flat_offset(name, -1)

    def test_non_avcam_has_no_flat_convention(self):
        with self.assertRaises(m.AddressError):
            m.ghidra_from_flat_offset("im.elf", 0)

    def test_kallsyms_base_matches_open_program(self):
        # get_metadata on the shared headless server (2026-11-30) reports
        # ffffff8008080000 for vmlinux-kallsyms.elf.
        prog = m.PROGRAMS["vmlinux-kallsyms.elf"]
        self.assertEqual(prog.ghidra_image_base, 0xFFFFFF8008080000)
        self.assertEqual(prog.file_offset_to_ghidra, 0xFFFFFF800807FE40)
        self.assertTrue(prog.source_image_base.startswith("[O]"))

    def test_flat_crosscheck_passes_for_both_wrappers(self):
        checked = 0
        for name in (self.V1, self.V2):
            prog = m.PROGRAMS[name]
            if not prog.absolute_path().is_file() or \
                    not (m.PROJECT_ROOT / m.AVCAM_FLAT).is_file():
                continue
            with self.subTest(program=name):
                status, detail = m.flat_status(prog)
                self.assertEqual(status, "PASS", detail)
            checked += 1
        if checked == 0:
            self.skipTest("av-cam ELF wrappers or av-cam.bin not present")

    def test_flat_crosscheck_detects_size_and_byte_mismatch(self):
        flat = m.PROJECT_ROOT / m.AVCAM_FLAT
        prog = m.PROGRAMS[self.V2]
        if not prog.absolute_path().is_file() or not flat.is_file():
            self.skipTest("av-cam ELF wrappers or av-cam.bin not present")
        fixtures = m.PROJECT_ROOT / "artifacts" / "tests" / "a6700_address_map"
        fixtures.mkdir(parents=True, exist_ok=True)
        short = fixtures / "av-cam-short.bin"
        flipped = fixtures / "av-cam-flipped.bin"
        try:
            short.write_bytes(b"\x00" * 16)
            status, detail = m.flat_status(prog, flat_path=short)
            self.assertEqual(status, "FAIL")
            self.assertIn("size", detail)
            # One flipped byte at flat offset 0x30C380 must be reported.
            data = bytearray(flat.read_bytes())
            data[0x30C380] ^= 0xFF
            flipped.write_bytes(bytes(data))
            status, detail = m.flat_status(prog, flat_path=flipped)
            self.assertEqual(status, "FAIL")
            self.assertIn("0x30c380", detail)
        finally:
            for path in (short, flipped):
                path.unlink(missing_ok=True)

    def test_check_covers_avcam_rows(self):
        checks = m.check_programs([m.PROGRAMS[self.V1], m.PROGRAMS[self.V2]])
        self.assertEqual([c.name for c in checks], [self.V1, self.V2])
        self.assertFalse([c for c in checks if c.status == "FAIL"])
        if all(c.status == "SKIP" for c in checks):
            self.skipTest("av-cam ELF wrappers not present")
        for check in checks:
            with self.subTest(program=check.name):
                self.assertEqual(check.status, "PASS", check.detail)
                self.assertIn("flat matches", check.detail)


class RoundTripTests(unittest.TestCase):
    CASES = {
        "av-cam-a6700-v2.elf": {
            "elf": (0xFFFFFFC001000000, 0xFFFFFFC0010000A8),
            "file": (0x1000, 0x10A8, 0xD2B767),
        },
        "av-cam-a6700.elf": {
            "elf": (0xFFFFFFC001000000, 0xFFFFFFC00130C3F8),
            "file": (0x0, 0x78, 0xD2A767),
        },
        "appFw.so": {
            "elf": (0x0, 0x600, 0x176D090, 0x3632CD0),
            "file": (0x0, 0x176D090, 0x448A430, 0x4F10950),
        },
        "libObj.so": {
            "elf": (0x0, 0x600B0, 0x1EA288),
            "file": (0x0, 0x600B0, 0x2A0000),
        },
        "dmm.ko": {
            "elf": (0x0, 0xF18, 0xC2D7),
            "file": (0x68, 0xC6A0, 0x102C0),
        },
        "im.elf": {
            "elf": (0x400000, 0x402490, 0x4071F0),
            "file": (0x0, 0x2490, 0x8C50),
        },
        "cpapp-b.bin": {
            "elf": (0x108000, 0x7744BC, 0x12182B7),
            "file": (0x0, 0x66C4BC, 0x11102B7),
        },
        "loader_spi.bin": {"file": (0x0, 0x1234, 0x98EF)},
        "vmlinux-kallsyms.elf": {
            "elf": (0xFFFFFF8008080000, 0xFFFFFF80086CE007),
            "file": (0x1C0, 0x64E1C7),
        },
    }

    def test_elf_round_trip(self):
        for name, groups in self.CASES.items():
            for va in groups.get("elf", ()):
                with self.subTest(program=name, va=hex(va)):
                    ghidra = m.ghidra_from_elf_va(name, va)
                    self.assertEqual(m.elf_va_from_ghidra(name, ghidra), va)

    def test_file_round_trip(self):
        for name, groups in self.CASES.items():
            for offset in groups.get("file", ()):
                with self.subTest(program=name, offset=hex(offset)):
                    ghidra = m.ghidra_from_file_offset(name, offset)
                    self.assertEqual(
                        m.file_offset_from_ghidra(name, ghidra), offset)


class ResolveTests(unittest.TestCase):
    def test_table_hits_are_identity(self):
        self.assertIs(m.resolve("dmm.ko"), m.PROGRAMS["dmm.ko"])
        self.assertIs(m.resolve("appFw.so"), m.PROGRAMS["appFw.so"])

    def test_unknown_names_refused(self):
        for name in ("nope.so", "", "../etc/passwd", "a/b", "unknown.bin"):
            with self.subTest(name=name):
                with self.assertRaises(m.UnknownProgram):
                    m.resolve(name)

    def test_unknown_program_refused_by_conversion(self):
        with self.assertRaises(m.UnknownProgram):
            m.ghidra_from_elf_va("nope.so", 0)

    def test_other_module_uses_the_same_rule(self):
        path = m.PROJECT_ROOT / m.USR_FULL / "kmod" / "upm.ko"
        if not path.is_file():
            self.skipTest("upm.ko not present")
        prog = m.resolve("upm.ko")
        self.assertTrue(prog.et_rel)
        self.assertEqual(prog.ghidra_image_base, 0x100000)
        self.assertEqual(prog.elf_va_to_ghidra, 0x100028)
        self.assertEqual(prog.file_offset_to_ghidra, 0xFFFC0)
        self.assertEqual(m.ghidra_from_file_offset(prog, prog.text_file_offset),
                         0x100028)


class DriftTests(unittest.TestCase):
    def test_slides_match_elf_headers(self):
        checked = 0
        for name in m.PROGRAM_ORDER:
            prog = m.PROGRAMS[name]
            if prog.kind == "flat":
                continue
            if not prog.absolute_path().is_file():
                continue
            with self.subTest(program=name):
                derived = m.derive_slides(prog)
                self.assertEqual(derived.elf_va_to_ghidra, prog.elf_va_to_ghidra)
                self.assertEqual(derived.file_offset_to_ghidra,
                                 prog.file_offset_to_ghidra)
                self.assertEqual(derived.segments, prog.segments)
            checked += 1
        if checked == 0:
            self.skipTest("no ELF artifacts present")

    def test_flat_sizes_and_slides(self):
        checked = 0
        for name in m.PROGRAM_ORDER:
            prog = m.PROGRAMS[name]
            if prog.kind != "flat":
                continue
            path = prog.absolute_path()
            if not path.is_file():
                continue
            with self.subTest(program=name):
                self.assertEqual(path.stat().st_size, prog.image_size)
                self.assertEqual(prog.elf_va_to_ghidra, 0)
            checked += 1
        if checked == 0:
            self.skipTest("no flat artifacts present")

    def test_check_programs_reports_no_drift(self):
        checks = m.check_programs()
        self.assertTrue(checks)
        self.assertFalse([c for c in checks if c.status == "FAIL"])


if __name__ == "__main__":
    unittest.main()
