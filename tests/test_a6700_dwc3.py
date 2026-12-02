"""Source-level checks for the ILCE-6700 CXD90045 DWC3 port (E9283, M0/M1).

The port is the device model in emulators/qemu-a6700/hw/usb/cxd90045_dwc3.c,
hooked into the machine by the opt-in property dwc3-gadget (default off).
These tests pin the contract that E9283 requires before any probe run:

  * the property is default off and no device is created unless it is on (A-01);
  * the window is 0xF10CC000, size 0x4000, overlap priority 1 (R1, M8);
  * the interrupt is GIC SPI 184 = INTID 216, level-high (R2, M7);
  * the device is peripheral-only, with no host-mode state (R8);
  * the hypothesis GHWPARAMS profile is labelled, not a6700 evidence (R4, M4);
  * the a6400 captured start gate is absent (M14);
  * the strict DMA window comes from the machine (R9, M6);
  * the a6400 overlay source is unchanged by this port.

No QEMU, firmware, camera, USB, SD or /dev/mem input is involved.
"""
from __future__ import annotations

import hashlib
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEVICE = ROOT / "emulators/qemu-a6700/hw/usb/cxd90045_dwc3.c"
MACHINE = ROOT / "emulators/qemu-a6700/hw/arm/sony-a6700.c"
INSTALL = ROOT / "emulators/qemu-a6700/install_machine.sh"
A6400_OVERLAY = ROOT / "emulators/qemu-a6400/qemu-overlay/hw/usb/cxd90045_dwc3.c"
# The a6700 port must not edit the a6400 overlay. The pin moves only with an
# a6400 change of its own: E0818 (strict bulk OUT on odd physical resources)
# replaced 0d17cee8… (E9283, E9296) with the hash below.
A6400_OVERLAY_SHA256 = "ba4e30de2d286a83ea722460a2258d0d1fcfd192c3981e9844d6a227861aec49"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _init_body(text: str) -> str:
    """Return the body of sony_a6700_init (machine init), brace-matched."""
    start = text.index("static void sony_a6700_init(MachineState *machine)")
    open_brace = text.index("{", start)
    depth = 0
    for i in range(open_brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace:i + 1]
    raise AssertionError("unterminated sony_a6700_init")


def _dwc3_block(init: str) -> str:
    """Return the body of the 'if (ms->dwc3_gadget) { ... }' block."""
    marker = "if (ms->dwc3_gadget) {"
    start = init.index(marker) + len(marker)
    depth = 1
    for i in range(start, len(init)):
        if init[i] == "{":
            depth += 1
        elif init[i] == "}":
            depth -= 1
            if depth == 0:
                return init[start:i]
    raise AssertionError("unterminated dwc3-gadget block")


class Dwc3PropertyDefaultOffTests(unittest.TestCase):
    def test_struct_field_defaults_are_off(self) -> None:
        text = _read(MACHINE)
        # QOM instance memory is zeroed, so a bool field with no initializer is off.
        self.assertIn("bool dwc3_gadget;", text)
        self.assertNotRegex(text, r"dwc3_gadget\s*=\s*true")

    def test_property_is_registered_with_expected_name(self) -> None:
        text = _read(MACHINE)
        self.assertIn('object_class_property_add_bool(oc, "dwc3-gadget",', text)
        self.assertIn('object_class_property_add_str(oc, "dwc3-hwparams",', text)

    def test_default_on_is_never_set_by_class_init(self) -> None:
        text = _read(MACHINE)
        class_init = text[text.index("static void sony_a6700_machine_class_init"):]
        self.assertNotIn("sony_a6700_set_dwc3_gadget(", class_init)

    def test_device_is_created_only_inside_the_guard(self) -> None:
        init = _init_body(_read(MACHINE))
        self.assertEqual(init.count("qdev_new(A6700_DWC3_TYPE)"), 1)
        self.assertIn("if (ms->dwc3_gadget) {", init)
        block = _dwc3_block(init)
        self.assertIn("qdev_new(A6700_DWC3_TYPE)", block)

    def test_hwparams_without_gadget_is_rejected(self) -> None:
        init = _init_body(_read(MACHINE))
        self.assertIn("} else if (ms->dwc3_hwparams && *ms->dwc3_hwparams) {", init)
        self.assertIn("dwc3-hwparams requires dwc3-gadget=on", init)


class Dwc3MapTests(unittest.TestCase):
    def test_window_base_and_priority(self) -> None:
        text = _read(MACHINE)
        self.assertIn("#define A6700_DWC3_MMIO_BASE   0xF10CC000ULL", text)
        block = _dwc3_block(_init_body(text))
        self.assertIn("sysbus_mmio_map_overlap(dwc3, 0, A6700_DWC3_MMIO_BASE, 1);", block)

    def test_device_window_size_is_16_kib(self) -> None:
        self.assertIn("#define DWC3_MMIO_SIZE      0x4000", _read(DEVICE))
        self.assertEqual(0x4000, 16 * 1024)

    def test_window_end_stays_below_unmapped_page(self) -> None:
        base = 0xF10CC000
        end = base + 0x4000
        self.assertEqual(end, 0xF10D0000)  # 0xF10D0000..0xF10D0FFF stays catch-all (Q6)

    def test_xhci_range_is_not_mapped(self) -> None:
        init = _init_body(_read(MACHINE))
        self.assertNotIn("0xF10C0000", _dwc3_block(init))
        self.assertNotIn("0xF10C0000", init.replace("0xF10CC000", ""))

    def test_offset_bias_matches_upstream_layout(self) -> None:
        # E9283 M2 [A, upstream]: REG_GCTL 0x110 maps controller 0xF10C0000 + 0xC110.
        self.assertEqual(0xF10CC000 + 0x0110 - 0xC110, 0xF10C0000)
        # DCTL (window 0x704) is controller 0xF10C0000 + 0xC704 [A, upstream].
        self.assertEqual(0xF10CC000 + 0x0704, 0xF10C0000 + 0xC704)


class Dwc3IrqTests(unittest.TestCase):
    def test_spi_184_is_intid_216(self) -> None:
        text = _read(MACHINE)
        self.assertIn("#define A6700_DWC3_INTID       216", text)
        self.assertIn("#define A6700_DWC3_GIC_INPUT   (A6700_DWC3_INTID - 32)", text)
        self.assertEqual(216 - 32, 184)

    def test_irq_is_connected_to_gic_input(self) -> None:
        block = _dwc3_block(_init_body(_read(MACHINE)))
        self.assertIn(
            "sysbus_connect_irq(dwc3, 0, qdev_get_gpio_in(gic, A6700_DWC3_GIC_INPUT));",
            block,
        )

    def test_device_drives_level_from_gevntcount(self) -> None:
        # Level-high model (R2): the line follows (!masked && gevntcount > 0).
        text = _read(DEVICE)
        self.assertIn("int level = (!masked && s->gevntcount > 0) ? 1 : 0;", text)


class Dwc3RoleTests(unittest.TestCase):
    def test_device_header_pins_peripheral_role(self) -> None:
        text = _read(DEVICE)
        self.assertIn("Role [a6700, E9283 R8]: peripheral only.", text)

    def test_no_host_mode_state_or_xhci_registers(self) -> None:
        text = _read(DEVICE)
        # The header may name the xHCI range in prose; no identifiers, register
        # defines or role knobs for host mode may exist.
        for token in ("xhci_", "XHCI_", "DWC3_MODE_HOST", "GHWPARAMS0_MODE_HOST",
                      "extcon", "dr_mode"):
            self.assertNotIn(token, text, token)


class Dwc3HwparamsTests(unittest.TestCase):
    def test_profile_names_are_defined(self) -> None:
        text = _read(DEVICE)
        self.assertIn('#define DWC3_HWPARAMS_GADGET          "gadget"', text)
        self.assertIn('#define DWC3_HWPARAMS_HYPOTHESIS_DRD  "hypothesis-drd"', text)

    def test_hypothesis_profile_is_labelled_not_measured(self) -> None:
        text = _read(DEVICE)
        idx = text.index("[A] hypothesis-drd profile")
        window = text[idx:idx + 400]
        self.assertIn("NOT a6700 measurements", window)
        self.assertIn("E9283 M4", window)

    def test_hypothesis_values_only_enter_under_hypothesis_branch(self) -> None:
        text = _read(DEVICE)
        branch = text.index("if (s->hwparams == CXD_DWC3_HWPARAMS_HYPOTHESIS_DRD) {")
        values = text.index("0x4020404aU")
        self.assertGreater(values, branch)
        # Default path must still return the port's gadget constants.
        self.assertLess(branch, text.index("case REG_GHWPARAMS0:\n        return 0x20204008U;"))
        self.assertIn("return 0x20204008U;", text)

    def test_unknown_profile_fails_closed_in_realize(self) -> None:
        text = _read(DEVICE)
        self.assertIn("unknown hwparams-profile", text)
        self.assertIn("error_setg(errp,", text)

    def test_machine_property_describes_labelled_profiles(self) -> None:
        text = _read(MACHINE)
        self.assertIn("'hypothesis-drd' (labelled", text)

    def test_default_profile_is_gadget(self) -> None:
        text = _read(DEVICE)
        self.assertIn("if (!s->hwparams_profile ||", text)
        self.assertIn("s->hwparams = CXD_DWC3_HWPARAMS_GADGET;", text)


class Dwc3StartGateTests(unittest.TestCase):
    def test_a6400_captured_start_gate_is_absent(self) -> None:
        text = _read(DEVICE)
        self.assertNotIn("captured_start_gate", text)
        self.assertNotIn("captured-start-gate", text)
        self.assertNotIn("captured_hwparams", text)
        self.assertNotIn("add_subregion", text)

    def test_start_gate_address_only_appears_in_removal_note(self) -> None:
        text = _read(DEVICE)
        self.assertEqual(text.count("0xF0200024"), 1)
        self.assertIn("M14 (E9283)", text)


class Dwc3StrictRamTests(unittest.TestCase):
    def test_ram_window_comes_from_machine_properties(self) -> None:
        text = _read(DEVICE)
        self.assertIn('DEFINE_PROP_UINT64("ram-base", CxdDwc3State, ram_base, 0),', text)
        self.assertIn('DEFINE_PROP_UINT64("ram-size", CxdDwc3State, ram_size, 0),', text)

    def test_no_a6400_ram_constants_remain(self) -> None:
        # Whole-literal match: 0x400000000 (the a6700 base, in a comment) must
        # not count as the a6400 0x40000000 literal.
        text = _read(DEVICE)
        for literal in ("0x40000000", "0x80000000", "0xbf800000", "0xBF800000"):
            self.assertIsNone(re.search(literal + r"[uUlL]*\b", text), literal)

    def test_machine_passes_a6700_ram_base_and_size(self) -> None:
        block = _dwc3_block(_init_body(_read(MACHINE)))
        self.assertIn('qdev_prop_set_uint64(dev, "ram-base", A6700_RAM_BASE);', block)
        self.assertIn('qdev_prop_set_uint64(dev, "ram-size", machine->ram_size);', block)

    def test_strict_ram_range_fails_closed_when_undeclared(self) -> None:
        text = _read(DEVICE)
        self.assertIn("if (s->ram_size == 0 || address < s->ram_base) {", text)


class Dwc3InstallerTests(unittest.TestCase):
    def test_installer_copies_device_source(self) -> None:
        text = _read(INSTALL)
        self.assertIn(
            'cp "$HERE/hw/usb/cxd90045_dwc3.c" "$SRC/hw/usb/cxd90045_dwc3.c"', text
        )

    def test_installer_registers_device_in_meson(self) -> None:
        text = _read(INSTALL)
        self.assertIn(
            "arm_ss.add(when: ['CONFIG_SONY_A6700', 'TARGET_AARCH64'], "
            "if_true: files('../usb/cxd90045_dwc3.c'))",
            text,
        )


class Dwc3A6400OverlayUntouchedTests(unittest.TestCase):
    def test_a6400_overlay_source_hash_is_unchanged(self) -> None:
        digest = hashlib.sha256(A6400_OVERLAY.read_bytes()).hexdigest()
        self.assertEqual(digest, A6400_OVERLAY_SHA256)

    def test_derived_device_is_not_a_copy_of_the_overlay(self) -> None:
        self.assertNotEqual(
            hashlib.sha256(DEVICE.read_bytes()).hexdigest(), A6400_OVERLAY_SHA256
        )


class Dwc3DefaultBootIdentityTests(unittest.TestCase):
    def test_default_init_path_has_no_dwc3_side_effects(self) -> None:
        # Outside the guard, the only dwc3 text in init is the guard itself
        # and the reject branch; nothing maps or connects by default.
        init = _init_body(_read(MACHINE))
        stripped = init.replace(_dwc3_block(init), "")
        self.assertNotIn("A6700_DWC3", stripped)
        self.assertNotIn("0xF10CC000", stripped)

    def test_no_default_qtree_device_name_in_machine_outside_guard(self) -> None:
        text = _read(MACHINE)
        self.assertEqual(len(re.findall(r'qdev_new\(\s*"cxd90045-dwc3"\s*\)', text)), 0)


if __name__ == "__main__":
    unittest.main()
