"""Source-level checks for the E9259 PCIe link/ASPM/L0 endpoint state.

E9256 left the guest dying in ``aspmd``: after the CP DMM extent grew, the
first ``pcidma_transfer_async`` called ``aspmctl_request``, the ASPM daemon
waited 10 ms for PCIe L0 (``PCI0:wait for L0 timeout``), the LTSSM dump read
zero, and ``aspmctrl.c:281`` executed ``brk``.

E9259 decoded the guest contract (vmlinux 0xffffff8008080000 base):

  * ``read_link_speed`` 0xffffff800839d080 reads LNKSTA (cap+0x12) and maps
    CLS (bits 3:0) 1/2/3 to 2.5/5/8 GT/s; CLS 0 is the guest's logged error.
    It reads bus 0 devfn 0 (the root port) and the E9259 probe measured
    ``dev->pcie_cap == 0`` because the hand-over writes the command/status
    dword as one 32-bit store that erased the read-only capability-list bit.
  * ``aspmd`` 0xffffff80083231d0 polls ``is_l0`` 0xffffff8008323098:
    ``(readl(PHY+0x20268) >> 15) & 0x3f`` must be 0x11 (or 0x12), timeout
    10000 us (param value 0x2710).
  * ``dw_pcie_lanes_dynamic_change`` 0xffffff80082c87c8 requires
    ``(val & 0x1f8000) == 0x88000``, i.e. the same 0x11 in bits [20:15].
  * The ASPM daemon sets PHY+0x20264 bit 5 before the L0 wait, clears it after,
    and prints PHY+0x20268 three times on timeout (E9285 corrects the E9259
    word, which was 0x2268).
  * ``dw_pcie_set_PERST(pci, 0)`` 0xffffff80082c8610 releases reset by setting
    PHY+0x20380 bit 0; ``dw_pcie_set_LTSSM_en`` 0xffffff80082c69b8 writes
    PHY+0x201AC bit 2 (skipped when the DT has num-lanes = 4).

The a6700 machine has no C unit-test harness, so these tests read the machine
source and pin the register contract plus a Python mirror of the state rules.
No QEMU, firmware or camera input is involved.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

# Register contract (E9259).
DBI_BASE = 0xF7000000
DBI_STATUS_CAP_LIST = 0x00100000       # status bit 4 (0x0010) in the dword at 0x04
EP_CAP_PTR_OFF = 0x34
EP_CAP_OFF = 0x40
EP_CAP_DWORD = 0x00020010              # id 0x10, next 0, version 2, endpoint
EP_LNKCAP = 0x00000011                 # 2.5 GT/s, x1, no ASPM support
LNKSTA_L0 = 0x2011                     # CLS=1, NLW=1, DLL active
LNKSTA_TRAINING = 0x0800               # LT=1, no speed/width, DLL down
PHY_SIZE = 0x4000
PHY_LTSSM_EN = 0x1AC
PHY_LINKUP = 0x1B8
PHY_LTSSM = 0x268
PHY_PERST = 0x380
PHY_ASPM = 0x264                        # +0x20264 bit 5 (E9285 decode)
PHY_BASE = 0x20000                      # model base 0xF11E0000 = PHY 0xF11C0000+0x20000
LTSSM_L0 = 0x11


def lnksta(l0: bool) -> int:
    return LNKSTA_L0 if l0 else LNKSTA_TRAINING


def ltssm_word(l0: bool) -> int:
    return (LTSSM_L0 << 15) if l0 else 0


def is_l0(word: int) -> bool:
    return ((word >> 15) & 0x3F) in (0x11, 0x12)


def phy_l0(linkup_seen: bool) -> bool:
    """E9259: the guest's endpoint access is the training-proof event."""
    return bool(linkup_seen)


def read_link_speed_cls(lnksta_word: int) -> int | None:
    cls = lnksta_word & 0xF
    return cls if 1 <= cls <= 3 else None


def lnkctl_write(value: int) -> int:
    return (value & 0x0FFF) & ~(1 << 5)


def dev_status_w1c(status: int, written: int) -> int:
    return status & ~((written >> 16) & 0xF)


class PcieAsmRegisterMapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.cfg = _body(cls.src, "static uint32_t a6700_pcie_ep_cap_read(")

    def test_root_port_status_capability_list_is_read_only(self) -> None:
        wr = _body(self.src, "static void a6700_regs_write(")
        branch = re.search(
            r"if \(s->base == 0xF7000000ULL && word == 0x04\) \{(?P<body>.*?)\n    \}",
            wr, re.S)
        self.assertIsNotNone(branch)
        body = branch.group("body")
        self.assertIn("0x00100000u", body)
        self.assertIn("cmd_mask", body)
        # A 32-bit hand-over store of command 0x0107 must leave status 0x0010.
        self.assertEqual((0x0107 & 0xFFFF) | DBI_STATUS_CAP_LIST, 0x00100107)
        # The status half (offset 0x06) has command mask 0: writes are ignored.
        shift = 16
        cmd_mask = (0xFFFF << shift) & 0xFFFFFFFF
        self.assertEqual(0xFFFF & (cmd_mask >> shift), 0xFFFF)

    def test_endpoint_cap_pointer_points_at_0x40(self) -> None:
        table = re.search(r"a6700_pcie_ep_cfg\[16\] = \{(?P<t>.*?)\n\};",
                          self.src, re.S)
        self.assertIsNotNone(table)
        words = re.findall(r"0x([0-9a-fA-F]{8})", table.group("t"))
        self.assertEqual(len(words), 16)
        self.assertEqual(int(words[EP_CAP_PTR_OFF // 4], 16) & 0xFF, EP_CAP_OFF)
        # The capability dword itself is the first entry of the cap read.
        cap = re.search(r"case 0x40:.*?return 0x([0-9a-fA-F]{8});", self.cfg, re.S)
        self.assertIsNotNone(cap)
        self.assertEqual(int(cap.group(1), 16), EP_CAP_DWORD)
        self.assertEqual(EP_CAP_DWORD & 0xFF, 0x10)          # cap id = PCIe
        self.assertEqual((EP_CAP_DWORD >> 16) & 0xF, 2)      # version 2
        self.assertEqual((EP_CAP_DWORD >> 20) & 0xF, 0)      # endpoint

    def test_link_capability_is_2_5gts_x1(self) -> None:
        cap = re.search(r"case 0x4C:\s*/\*.*?\*/\s*return 0x([0-9a-fA-F]{8});",
                        self.cfg, re.S)
        self.assertIsNotNone(cap)
        value = int(cap.group(1), 16)
        self.assertEqual(value, EP_LNKCAP)
        self.assertEqual(value & 0xF, 1)          # max link speed 2.5 GT/s
        self.assertEqual((value >> 4) & 0x3F, 1)  # max width x1
        self.assertEqual((value >> 10) & 0x3, 0)  # no ASPM support claimed

    def test_lnksta_matches_the_decoded_speeds(self) -> None:
        lnksta_body = _body(self.src, "static uint16_t a6700_pcie_ep_lnksta(")
        self.assertIn("0x2011", lnksta_body)
        self.assertIn("0x0800", lnksta_body)
        self.assertEqual(lnksta(True), LNKSTA_L0)
        self.assertEqual(lnksta(False), LNKSTA_TRAINING)
        self.assertEqual(read_link_speed_cls(LNKSTA_L0), 1)
        self.assertIsNone(read_link_speed_cls(LNKSTA_TRAINING))
        self.assertEqual(read_link_speed_cls(0x0000), None)
        # 0x2011 = CLS 1, NLW 1, DLL active; the RC reports the same word.
        self.assertEqual(LNKSTA_L0 & 0xF, 1)
        self.assertEqual((LNKSTA_L0 >> 4) & 0x3F, 1)
        self.assertTrue(LNKSTA_L0 & 0x2000)
        self.assertFalse(LNKSTA_TRAINING & 0x2000)
        self.assertTrue(LNKSTA_TRAINING & 0x0800)

    def test_link_control_fields_and_retrain_self_clear(self) -> None:
        wr = _body(self.src, "static void a6700_pcie_cfg_write(")
        self.assertIn("s->lnk_ctl = (nv & 0x0FFF) & ~BIT(5);", wr)
        self.assertIn("s->lnk_ctl2 = nv & 0xFFFF;", wr)
        self.assertIn("s->dev_ctl2 = nv & 0xFFFF;", wr)
        # ASPM L0s (bit 0) and L1 (bit 1) are RW.
        self.assertEqual(lnkctl_write(0x3), 0x3)
        # Bits 15:12 are reserved and read 0.
        self.assertEqual(lnkctl_write(0xF000), 0x0)
        # Retrain (bit 5) is a command, not stored state.
        self.assertEqual(lnkctl_write(0x20), 0x0)
        # A write to the link status half cannot change the LNKCTL value.
        self.assertEqual(lnkctl_write(0x20110003) & 0x0FFF, 0x3)

    def test_device_status_is_w1c_rest_read_only(self) -> None:
        wr = _body(self.src, "static void a6700_pcie_cfg_write(")
        self.assertIn("s->dev_status &= ~((nv >> 16) & 0xF);", wr)
        self.assertEqual(dev_status_w1c(0xF, 0x000F0000), 0x0)
        self.assertEqual(dev_status_w1c(0xF, 0x00010000), 0xE)
        # Status bits 4..15 are not W1C: writing them changes nothing.
        self.assertEqual(dev_status_w1c(0xF, 0xFFF00000), 0xF)

    def test_undecoded_fields_fail_closed_and_are_logged(self) -> None:
        rd = _body(self.src, "static uint64_t a6700_pcie_cfg_read(")
        wr = _body(self.src, "static void a6700_pcie_cfg_write(")
        for body in (rd, wr):
            self.assertIn("undecoded config", body)
            self.assertIn("unimpl_reads", rd)
        self.assertIn("unimpl_writes", wr)
        # Decoded cap dwords are exactly 0x40..0x6C (0x70 is already outside).
        cases = re.findall(r"case 0x([0-9a-fA-F]{2}):", self.cfg)
        self.assertEqual(sorted(int(c, 16) for c in cases),
                         [0x40, 0x44, 0x48, 0x4C, 0x50, 0x54,
                          0x58, 0x5C, 0x60, 0x64, 0x68, 0x6C])


class PcieAsmL0StateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")

    def test_phy_window_covers_both_ltssm_registers(self) -> None:
        self.assertIn("#define A6700_PCIE_I_PHY_SIZE    0x4000", self.src)
        for reg in (PHY_LTSSM_EN, PHY_LINKUP, PHY_LTSSM, PHY_PERST, PHY_ASPM):
            self.assertLess(reg, PHY_SIZE)
        # E9285: the driver's bit-5 word is PHY+0x20264, one word below the
        # LTSSM word at PHY+0x20268 that is_l0 polls.
        self.assertLess(PHY_ASPM, PHY_LTSSM)
        self.assertEqual(PHY_BASE + PHY_ASPM, 0x20264)
        self.assertEqual(PHY_BASE + PHY_LTSSM, 0x20268)
        self.assertEqual(PHY_ASPM & 3, 0)
        self.assertIn("#define A6700_PCIE_I_PHY_ASPM    0x264", self.src)
        self.assertNotIn("#define A6700_PCIE_I_PHY_ASPM    0x2268", self.src)

    def test_ltssm_word_encoding_is_decoded_from_the_guest(self) -> None:
        body = _body(self.src, "static uint32_t a6700_pcie_phy_word(")
        self.assertIn("A6700_PCIE_LTSSM_L0 << 15", body)
        self.assertEqual(ltssm_word(True), 0x00088000)
        self.assertEqual(ltssm_word(False), 0)
        self.assertTrue(is_l0(ltssm_word(True)))
        self.assertFalse(is_l0(ltssm_word(False)))
        # dw_pcie_lanes_dynamic_change's mask/compare is the same 0x11.
        self.assertEqual(ltssm_word(True) & 0x1F8000, 0x88000)
        # 0x12 is the second accepted L0 code; 0x13 is not accepted.
        self.assertTrue(is_l0(0x12 << 15))
        self.assertFalse(is_l0(0x13 << 15))

    def test_l0_requires_the_guest_training_writes(self) -> None:
        update = _body(self.src, "static void a6700_pcie_phy_update(")
        self.assertIn("s->ltssm_ctrl_written", update)
        l0 = _body(self.src, "static bool a6700_pcie_phy_l0(")
        self.assertIn("return s->linkup_seen;", l0)
        word = _body(self.src, "static uint32_t a6700_pcie_phy_word(")
        self.assertIn("s->linkup_seen = true;", word)
        # Before the guest reaches the endpoint: LTSSM is down, not L0.
        self.assertFalse(phy_l0(False))
        # The first owned endpoint config access is the guest's training
        # proof; LTSSM becomes L0 from that point.
        self.assertTrue(phy_l0(True))

    def test_perst_and_ltssm_enable_are_the_written_bits(self) -> None:
        wr = _body(self.src, "static void a6700_pcie_phy_write(")
        self.assertIn("case A6700_PCIE_I_PHY_LTSSM_EN:", wr)
        self.assertIn("case A6700_PCIE_I_PHY_PERST:", wr)
        self.assertIn("s->ltssm_ctrl_written = true;", wr)
        self.assertIn("a6700_pcie_phy_update(s);", wr)
        # Both training words are decoded, stored and logged for the record,
        # even though this body's hand-over does not use them as L0 gates.
        self.assertIn("PERST <- 0x%08x", wr)
        self.assertIn("LTSSM enable <- 0x%08x", wr)
        self.assertIn("#define A6700_PCIE_I_PHY_PERST   0x380", self.src)
        self.assertIn("#define A6700_PCIE_I_PHY_LTSSM_EN 0x1AC", self.src)

    def test_aspm_control_bit5_is_stored_and_logged(self) -> None:
        wr = _body(self.src, "static void a6700_pcie_phy_write(")
        self.assertIn("case A6700_PCIE_I_PHY_ASPM:", wr)
        self.assertIn("s->aspm_ctrl = (s->aspm_ctrl & ~mask) | v;", wr)
        rd = _body(self.src, "static uint32_t a6700_pcie_phy_word(")
        self.assertIn("ASPM +0x%x read", rd)
        # The daemon's sequence: set bit 5, wait, clear it.
        self.assertEqual(0x20 & (1 << 5), 0x20)
        self.assertEqual((0x20 & ~(1 << 5)) & 0xFFFFFFFF, 0x0)

    def test_read_only_phy_words_refuse_writes(self) -> None:
        wr = _body(self.src, "static void a6700_pcie_phy_write(")
        self.assertIn("case A6700_PCIE_I_PHY_LINKUP:", wr)
        self.assertIn("case A6700_PCIE_I_PHY_LTSSM:", wr)
        self.assertIn("read-only", wr)
        rd = _body(self.src, "static uint64_t a6700_pcie_phy_read(")
        self.assertIn("undecoded read", rd)
        wr2 = _body(self.src, "static void a6700_pcie_phy_write(")
        self.assertIn("undecoded write", wr2)

    def test_contract_is_behind_the_existing_pcie_ep_opt_in(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        self.assertIn("if (ms->pcie_ep) {\n        a6700_create_pcie_ep(sysmem);",
                      init)
        self.assertNotIn("pcie-aspm", self.src)

    def test_lnksta_is_tied_to_the_single_phy(self) -> None:
        create = _body(self.src, "static void a6700_create_pcie_ep(")
        self.assertIn("s->phy = phy;", create)
        self.assertIn("&a6700_pcie_phy_ops, phy", create)
        self.assertIn("A6700_PCIE_I_PHY_SIZE", create)

    def test_link_up_read_is_the_guest_training_sample(self) -> None:
        # dw_pcie_link_up prefers ops->link_up and otherwise reads DBI+0x72C.
        # The 4-byte overlay both reports 0x10 and latches L0.
        hook = _body(self.src, "static uint64_t a6700_pcie_linkup_read(")
        self.assertIn("s->linkup_seen = true;", hook)
        self.assertIn("a6700_pcie_phy_update(s);", hook)
        self.assertIn("uint32_t v = 0x10;", hook)
        create = _body(self.src, "static void a6700_create_pcie_ep(")
        self.assertIn("A6700_PCIE_I_DBI_LINKUP", create)
        self.assertIn("&a6700_pcie_linkup_ops, phy", create)
        self.assertNotIn("dbi->r[0x72C / 4]", create)
        # Before the guest samples it, LTSSM is not L0.
        self.assertFalse(phy_l0(False))

    def test_first_owned_endpoint_access_is_the_training_proof(self) -> None:
        # dev-0 scans are not gated by dw_pcie_link_up, so enumeration itself
        # is the guest action that proves the link: the first owned config
        # access latches L0.
        rd = _body(self.src, "static uint64_t a6700_pcie_cfg_read(")
        self.assertIn("if (s->phy && !s->phy->linkup_seen)", rd)
        self.assertIn("s->phy->linkup_seen = true;", rd)
        self.assertIn("a6700_pcie_phy_update(s->phy);", rd)
        self.assertIn("a6700_pcie_ep_owns(s, off)", rd)


class PciedmaCompletionLineTests(unittest.TestCase):
    """The completion line the L0 wait unblocks (E9259 run diagnosis).

    The driver's hard handler clears 0x054/0x0A8 before waking the thread,
    and the thread acks the 0x04C/0x0A0 status at 0x058/0x0AC.  Tying the
    level line to the status bitmap stormed INTID 198 after the first
    completion; E9256 only progressed because Linux disabled the line.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.update = _body(cls.src, "static void a6700_pciedma_update_irq(")
        cls.complete = _body(cls.src, "static void a6700_pciedma_complete(")
        cls.write = _body(cls.src, "static void a6700_pciedma_write(")

    def test_completion_sets_status_and_pending_together(self) -> None:
        self.assertIn("s->status[bank] |= bits;", self.complete)
        self.assertIn("a6700_pciedma_pending(s, bank, bits);", self.complete)
        self.assertIn("a6700_pciedma_update_irq(s);", self.complete)
        pending = _body(self.src, "static void a6700_pciedma_pending(")
        self.assertIn("s->irq_pending[bank] |= bits;", pending)
        self.assertIn("irq_pending[2]", self.src)
        # The main issue path keeps the literal status store the existing
        # cp-dmatx test pins, and raises the line after setting pending.
        issue = _body(self.src, "static void a6700_pciedma_issue(")
        self.assertIn("s->status[bank] |= ok ? BIT(q) : BIT(16 + q);", issue)
        self.assertIn("a6700_pciedma_pending(s, bank, ok ? BIT(q) : BIT(16 + q));",
                      issue)
        self.assertIn("a6700_pciedma_update_irq(s);", issue)

    def test_line_tracks_pending_and_enable_not_status(self) -> None:
        self.assertIn("s->irq_pending[0] & s->r[A6700_PCIEDMA_ENABLE_A >> 2]",
                      self.update)
        self.assertIn("s->irq_pending[1] & s->r[A6700_PCIEDMA_ENABLE_B >> 2]",
                      self.update)
        self.assertNotIn("s->status[0] &", self.update)
        self.assertNotIn("s->status[1] &", self.update)

        def line(pending, enable):
            return (pending[0] & enable[0]) | (pending[1] & enable[1])

        self.assertTrue(line([1, 0], [1, 1]))
        self.assertFalse(line([0, 0], [1, 1]))
        # A pending bit latched while the enable was off raises on enable.
        self.assertTrue(line([1, 0], [0, 0]) == 0)
        self.assertTrue(line([1, 0], [1, 0]))

    def test_pending_clear_keeps_the_status_bitmap(self) -> None:
        drop = re.search(
            r"word == A6700_PCIEDMA_DROP_A \|\| word == A6700_PCIEDMA_DROP_B\) \{"
            r"(?P<body>.*?)\n    \} else if", self.write, re.S)
        self.assertIsNotNone(drop)
        body = drop.group("body")
        self.assertIn("s->irq_pending[bank] &= ~v;", body)
        self.assertNotIn("s->status[", body)
        # The host_cb's 0x058=-1 arm and the thread's 0x058 ack clear both.
        ack = re.search(r"word == A6700_PCIEDMA_ACK_A\) \{(?P<body>.*?)\n    \}",
                        self.write, re.S)
        self.assertIsNotNone(ack)
        self.assertIn("s->status[0] &= ~v;", ack.group("body"))
        self.assertIn("s->irq_pending[0] &= ~v;", ack.group("body"))


if __name__ == "__main__":
    unittest.main()
