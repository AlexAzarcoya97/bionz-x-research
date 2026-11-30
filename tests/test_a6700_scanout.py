"""Source-level checks for the opt-in a6700 ``display-scanout`` tap.

E9253 designed the stage-1 scanout tap and E9271 implemented it in
``emulators/qemu-a6700/hw/arm/sony-a6700.c``.  The machine has no C unit-test
harness, so these tests read the machine source (the same pattern as
``tests/test_a6700_cp_dmatx.py``) and pin the parts a regression would silently
change:

  * the properties exist, default to off/64/on respectively, and the frame cap
    is clamped to ``[1, 1024]``; the default machine sets none of them;
  * ``display-scanout=on`` requires an existing ``scanout-dir`` and the checks
    run before any hardware is created (``exit(1)``, never a silent fallback);
  * the fixed window is all-or-none, its format maps to 2 or 4 bytes per pixel,
    stride >= width and the window stays inside the 16 MiB cap and DRAM;
  * the tap latches at most two windows, refuses an unsupported bpp, an invalid
    span, an out-of-range window, an overlapping layout change and a third
    window, always with one ``a6700-scanout:`` line and no file;
  * the snapshot reads guest DRAM read-only, hashes the whole window, writes the
    raw dump before the JSON receipt and derives ``is_content`` only from
    ``nonzero_pixels > 0 and draw_count >= 2``;
  * the GPE hook runs after the model wrote every row and after the draw log
    line, and before the completion bit the guest waits on is raised;
  * the console viewer is behind ``CONFIG_PIXMAN`` with a logged refusal
    otherwise, and nothing in the tap is in a vmstate.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"


def _source() -> str:
    return MACHINE.read_text(encoding="utf-8")


def _block(src: str, signature: str) -> str:
    """Body of a function whose parameters span several lines.

    Uses the LAST occurrence of the signature, so a forward declaration earlier
    in the file does not win over the definition.
    """
    start = src.rindex(signature)
    return _body(src[start:], signature)


class ScanoutPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.init = _block(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_display_scanout_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"display-scanout\",\s*"
            r"sony_a6700_get_display_scanout,\s*"
            r"sony_a6700_set_display_scanout\);")
        self.assertIn("bool display_scanout;", self.src)
        getter = _block(self.src, "static bool sony_a6700_get_display_scanout(")
        setter = _block(self.src, "static void sony_a6700_set_display_scanout(")
        self.assertIn("return s->display_scanout;", getter)
        self.assertIn("s->display_scanout = value;", setter)
        # A QOM bool is zero-initialised; instance_init must not turn it on.
        instance_init = _block(self.src,
                               "static void sony_a6700_instance_init(Object *obj)")
        self.assertNotIn("display_scanout", instance_init)

    def test_scanout_dir_is_a_string_property(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_str\(oc, \"scanout-dir\",\s*"
            r"sony_a6700_get_scanout_dir,\s*sony_a6700_set_scanout_dir\);")
        self.assertIn("char *scanout_dir;", self.src)
        setter = _block(self.src, "static void sony_a6700_set_scanout_dir(")
        self.assertIn("g_free(s->scanout_dir);", setter)
        self.assertIn("s->scanout_dir = g_strdup(value);", setter)

    def test_max_frames_defaults_to_64_and_clamps_to_1024(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add\(oc, \"scanout-max-frames\", \"uint32\",\s*"
            r"sony_a6700_get_scanout_max_frames,\s*"
            r"sony_a6700_set_scanout_max_frames, NULL, NULL\);")
        self.assertIn("#define A6700_SCANOUT_MAX_FRAMES     1024", self.src)
        self.assertIn("#define A6700_SCANOUT_FRAMES_DEFAULT 64", self.src)
        instance_init = _block(self.src,
                               "static void sony_a6700_instance_init(Object *obj)")
        self.assertIn("s->scanout_max_frames = A6700_SCANOUT_FRAMES_DEFAULT;",
                      instance_init)
        setter = _block(self.src, "static void sony_a6700_set_scanout_max_frames(")
        self.assertIn("if (value < 1) {\n        value = 1;", setter)
        self.assertIn("if (value > A6700_SCANOUT_MAX_FRAMES) {\n"
                      "        value = A6700_SCANOUT_MAX_FRAMES;", setter)

    def test_console_defaults_to_on(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"scanout-console\",\s*"
            r"sony_a6700_get_scanout_console,\s*"
            r"sony_a6700_set_scanout_console\);")
        instance_init = _block(self.src,
                               "static void sony_a6700_instance_init(Object *obj)")
        self.assertIn("s->scanout_console = true;", instance_init)

    def test_fixed_window_properties_exist(self) -> None:
        for name, getter in (
            ("scanout-base", "sony_a6700_get_scanout_base"),
            ("scanout-width", "sony_a6700_get_scanout_width"),
            ("scanout-height", "sony_a6700_get_scanout_height"),
            ("scanout-stride", "sony_a6700_get_scanout_stride"),
        ):
            self.assertRegex(
                self.src,
                rf"object_class_property_add\(oc, \"{name}\", \"(uint64|uint32)\",\s*"
                rf"{getter},\s*sony_a6700_set_{getter.split('_get_')[1]}, "
                rf"NULL, NULL\);")
        self.assertRegex(
            self.src,
            r"object_class_property_add_str\(oc, \"scanout-format\",\s*"
            r"sony_a6700_get_scanout_format,\s*"
            r"sony_a6700_set_scanout_format\);")

    def test_scanout_fields_are_not_in_any_vmstate(self) -> None:
        for line in self.src.splitlines():
            if "VMSTATE" in line:
                self.assertNotIn("scanout", line)
        self.assertNotIn("vmstate_register(NULL, 0, &vmstate_a6700_scanout",
                         self.src)


class ScanoutValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.init = _block(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_scanout_dir_requires_the_tap_flag(self) -> None:
        m = re.search(
            r"if \(\(ms->scanout_dir && \*ms->scanout_dir\) && "
            r"!ms->display_scanout\) \{\s*error_report\(\"scanout-dir requires "
            r"display-scanout=on", self.init)
        self.assertIsNotNone(m)
        self.assertIn("exit(1);", self.init[m.start():m.start() + 400])

    def test_dir_is_required_and_must_already_exist(self) -> None:
        required = re.search(
            r"if \(!ms->scanout_dir \|\| !\*ms->scanout_dir\) \{\s*error_report\("
            r"\"display-scanout=on requires ", self.init)
        self.assertIsNotNone(required)
        self.assertIn("exit(1);", self.init[required.start():required.start() + 500])
        exists = self.init.index(
            'if (!g_file_test(ms->scanout_dir, G_FILE_TEST_IS_DIR)) {')
        self.assertLess(required.start(), exists)
        self.assertIn("exit(1);", self.init[exists:exists + 500])
        # The machine never creates the directory.
        self.assertNotIn("g_mkdir", self.src)
        self.assertNotIn("mkdir(", self.init)

    def test_dir_rejects_separators_and_control_characters(self) -> None:
        m = re.search(r"for \(p = ms->scanout_dir; \*p; p\+\+\) \{", self.init)
        self.assertIsNotNone(m)
        guard = self.init[m.start():m.start() + 600]
        for ch in ("','", "'='", "'\"'", "'\\\\'"):
            self.assertIn(ch, guard)
        self.assertIn("(unsigned char)*p < 0x20", guard)
        self.assertIn("exit(1);", guard)

    def test_fixed_window_is_all_or_none(self) -> None:
        m = re.search(r"if \(ms->scanout_format\) \{", self.init)
        self.assertIsNotNone(m)
        block = self.init[m.start():]
        self.assertIn("!ms->scanout_base || !ms->scanout_width ||", block)
        self.assertIn("!ms->scanout_height || !ms->scanout_stride", block)
        self.assertIn("all-or-none", block)
        # Giving geometry without a format is refused too.
        self.assertIn("} else if (ms->scanout_base || ms->scanout_width || "
                      "ms->scanout_height ||", block)

    def test_fixed_window_format_bpp_and_cap(self) -> None:
        bpp = _block(self.src, "static unsigned a6700_scanout_bpp_from_name(")
        self.assertIn('"rgba4444"', bpp)
        self.assertIn('"rgba8888"', bpp)
        self.assertIn('"rrggbbaa32"', bpp)
        self.assertIn("return 2;", bpp)
        self.assertIn("return 4;", bpp)
        self.assertIn("return 0;", bpp)
        self.assertIn("#define A6700_SCANOUT_MAX_BYTES      (16 * MiB)", self.src)
        m = re.search(r"if \(ms->scanout_format\) \{", self.init)
        block = self.init[m.start():self.init.index(
            "memory_region_add_subregion(sysmem, A6700_RAM_BASE, machine->ram);")]
        self.assertIn("ms->scanout_stride < ms->scanout_width", block)
        self.assertIn("bytes > A6700_SCANOUT_MAX_BYTES", block)
        self.assertIn("ms->scanout_base + bytes > machine->ram_size", block)

    def test_checks_run_before_the_machine_is_built(self) -> None:
        ram = self.init.index(
            "memory_region_add_subregion(sysmem, A6700_RAM_BASE, machine->ram);")
        for needle in ("scanout-dir requires display-scanout=on",
                       "display-scanout=on requires ",
                       "is not an existing directory",
                       "the fixed scanout window is all-or-none"):
            self.assertLess(self.init.index(needle), ram)


class ScanoutTapRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.draw = _block(cls.src, "static void a6700_scanout_draw(A6700Scanout *tap,")
        cls.read = _block(cls.src, "static bool a6700_scanout_read(")
        cls.snap = _block(cls.src, "static void a6700_scanout_snapshot(")

    def test_default_machine_returns_immediately(self) -> None:
        self.assertIn("if (!tap || !tap->enabled) {\n        return;\n    }",
                      self.draw)

    def test_refuses_unsupported_bpp(self) -> None:
        self.assertIn("if (bpp != 2 && bpp != 4) {", self.draw)
        self.assertIn("unsupported destination bpp", self.draw)
        self.assertIn("no snapshot", self.draw)
        # A refusal must never write a file.
        head = self.draw[:self.draw.index("if (!w || !h || dstride < w) {")]
        self.assertNotIn("g_file_set_contents", head)

    def test_refuses_invalid_span(self) -> None:
        self.assertIn("if (!w || !h || dstride < w) {", self.draw)
        self.assertIn("invalid span, no snapshot", self.draw)

    def test_refuses_window_beyond_cap_or_dram(self) -> None:
        self.assertIn(
            "bytes = (uint64_t)dstride * bpp * h;", self.draw)
        self.assertIn(
            "end = (uint64_t)dst + (uint64_t)(h - 1) * dstride * bpp + "
            "(uint64_t)w * bpp;", self.draw)
        self.assertIn("bytes > A6700_SCANOUT_MAX_BYTES || end > tap->ram_size",
                      self.draw)

    def test_latches_at_most_two_windows(self) -> None:
        self.assertIn("#define A6700_SCANOUT_MAX_SURFACES   2", self.src)
        self.assertIn("for (i = 0; i < A6700_SCANOUT_MAX_SURFACES; i++)", self.draw)
        self.assertIn("no free surface (two ", self.draw)
        # An overlapping window with a different layout is refused, not latched.
        self.assertIn("if (s->latched && end > s->base && "
                      "(uint64_t)dst < wend) {", self.draw)
        self.assertIn("different layout, no snapshot", self.draw)
        # A matching draw is accepted by base/stride/bpp containment.
        self.assertIn("if (bpp == s->bpp && dstride == s->stride_px && "
                      "dst >= s->base &&", self.draw)

    def test_snapshot_limit_writes_one_line_and_stops(self) -> None:
        self.assertIn("if (tap->capture_index >= tap->max_frames) {", self.draw)
        self.assertIn("if (!tap->limit_logged) {", self.draw)
        self.assertIn("snapshot limit reached", self.draw)
        self.assertIn("later draws are counted but not written", self.draw)

    def test_draw_counts_and_active_surface(self) -> None:
        self.assertIn("surf->draws++;", self.draw)
        self.assertIn("tap->active = idx;", self.draw)
        self.assertIn("s->draws = 0;", self.draw)

    def test_read_is_guest_read_only(self) -> None:
        self.assertIn("address_space_rw(&address_space_memory, "
                      "A6700_RAM_BASE + surf->base,", self.read)
        self.assertIn("MEMTXATTRS_UNSPECIFIED, buf, surf->bytes, false)", self.read)
        # Neither the reader nor the snapshot writes guest memory or touches a
        # device: both only read DRAM and write host files.
        for body in (self.read, self.snap):
            self.assertNotIn(", true)", body)
            self.assertNotIn("a6700_gpe_mem_rw", body)
            self.assertNotIn("memory_region_init", body)
            self.assertNotIn("qemu_set_irq", body)

    def test_snapshot_writes_raw_before_receipt(self) -> None:
        raw = self.snap.index("g_file_set_contents(raw_path,")
        js = self.snap.index("g_file_set_contents(json_path,")
        self.assertLess(raw, js)
        self.assertIn('g_strdup_printf("%s.raw", stem)', self.snap)
        self.assertIn('g_strdup_printf("%s.json", stem)', self.snap)
        self.assertIn('"surf%d-c%04" PRIu64 "-draw%016" PRIu64', self.snap)
        self.assertIn('"-%ux%u-%s"', self.snap)

    def test_hash_covers_the_whole_window(self) -> None:
        self.assertIn(
            "sha = g_compute_checksum_for_data(G_CHECKSUM_SHA256, buf, "
            "surf->bytes);", self.snap)
        self.assertIn('\\"raw_sha256\\": \\"%s\\"', self.snap)

    def test_is_content_rule(self) -> None:
        self.assertIn("is_content = nonzero > 0 && draw_count >= 2;", self.snap)
        self.assertIn('\\"is_content_rule\\": \\"nonzero_pixels > 0 and '
                      'draw_count >= 2\\"', self.snap)

    def test_receipt_carries_the_contract_fields(self) -> None:
        for field in ("geometry_source", "surface_index", "base_pa", "width",
                      "height", "stride_px", "bytes_per_pixel", "format",
                      "window_bytes", "gpe", "draw_count", "draws_on_surface",
                      "capture_index", "guest_time_ns", "trigger", "raw_file",
                      "raw_sha256", "raw_bytes", "analysis", "all_zero",
                      "uniform", "first_pixel", "nonzero_pixels",
                      "total_pixels", "is_content", "fbdump_command"):
            self.assertIn(f'\\"{field}\\"', self.snap)
        self.assertIn('\\"guest_time_ns\\": %" PRId64', self.snap)
        self.assertIn("qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)", self.snap)

    def test_fbdump_command_matches_the_stage0_tool(self) -> None:
        self.assertIn("tools.research.a6700_fbdump convert", self.snap)
        self.assertIn("--format %s --width %u --height %u --stride %u", self.snap)
        self.assertIn("--out %s", self.snap)

    def test_one_log_line_per_snapshot(self) -> None:
        self.assertEqual(
            self.snap.count('error_printf("a6700-scanout: snapshot c%04'),
            1)
        self.assertIn('" sha256=%s all_zero=%u uniform=%u nonzero=%" PRIu64 "/%"',
                      self.snap)

    def test_console_is_pixman_gated_with_a_logged_refusal(self) -> None:
        start = _block(self.src, "static void a6700_scanout_start(")
        self.assertIn("#ifdef CONFIG_PIXMAN", start)
        self.assertIn(
            "graphic_console_init(NULL, 0, &a6700_scanout_console_ops,", start)
        self.assertIn("screendump -f", start)
        self.assertIn("#else", start)
        self.assertIn("scanout-console=on refused", start)
        # The viewer only replaces the console surface; it is not a pixel source.
        blit = _block(self.src, "static void a6700_scanout_blit(")
        self.assertIn("qemu_create_displaysurface(surf->width, surf->height)",
                      blit)
        self.assertIn("dpy_gfx_replace_surface(tap->con, ds);", blit)


class ScanoutHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.exec = _block(cls.src, "static void a6700_gpe_draw_execute(")

    def test_hook_is_after_every_row_and_before_completion(self) -> None:
        hook = self.exec.index("a6700_scanout_draw(s->scanout,")
        status = self.exec.index("s->status[0] |= A6700_GPE_SYNC_BIT;")
        log = self.exec.index('qemu_log("a6700-gpe%u: draw #%llu')
        self.assertLess(log, hook)
        self.assertLess(hook, status)
        # It runs after the fill/blit helper returned, i.e. after the last row.
        self.assertGreater(hook, self.exec.index("if (!ok) {"))

    def test_hook_passes_the_draw_descriptor(self) -> None:
        call = self.exec[self.exec.index("a6700_scanout_draw(s->scanout,"):
                         self.exec.index("s->status[0] |= A6700_GPE_SYNC_BIT;")]
        for arg in ("s->id", "s->draw_count", "op", "kind", "dst", "w", "h",
                    "dstride", "dbpp", "src", "sstride"):
            self.assertIn(arg, call)

    def test_destination_bpp_follows_the_opcode(self) -> None:
        cases = {
            "0xE1": 2, "0xE0": 4, "0xE2": 1, "0x03": 2, "0x08": 2, "0x18": 4,
        }
        for op, bpp in cases.items():
            m = re.search(rf"case {op}:\n(?:.*\n)*?        dbpp = (\d);", self.exec)
            self.assertIsNotNone(m, op)
            self.assertEqual(int(m.group(1)), bpp, op)
        # The two 32-bpp blit aliases share one case arm.
        self.assertIn("case 0x01:\n    case 0x00:\n        kind = \"blit32\";\n"
                      "        dbpp = 4;", self.exec)

    def test_create_gpe_takes_the_tap_and_the_default_passes_null(self) -> None:
        self.assertRegex(
            self.src,
            r"static void a6700_create_gpe\(MemoryRegion \*sysmem, DeviceState \*gic,\s*"
            r"unsigned id,\s*hwaddr base, bool execute, bool sfifo_complete,\s*"
            r"bool draw, uint64_t ram_size,\s*A6700Scanout \*scanout\)")
        self.assertIn("s->scanout = scanout;", _block(
            self.src, "static void a6700_create_gpe("))
        self.assertEqual(self.src.count(
            "ms->display_scanout ? &ms->scanout : NULL);"), 2)

    def test_fill_and_blit_are_unchanged(self) -> None:
        # The tap adds no completion path: the draw engine still only completes
        # after the pixels are written.
        self.assertIn("s->draw_count++;", self.exec)
        self.assertEqual(self.src.count("s->status[0] |= A6700_GPE_SYNC_BIT;"), 1)


if __name__ == "__main__":
    unittest.main()
