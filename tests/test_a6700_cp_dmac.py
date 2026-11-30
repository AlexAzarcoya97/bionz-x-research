"""Unit tests for the CP-side PCIe DMAC reference model (E9239, rules C1-C16).

Covers tools/research/a6700_cp_dmac.py (the Python twin of the opt-in
cp-dmac-model device), the executor edge cases of E9239 section 7.4, the
runner switch --cp-dmac-model, and pins the C machine source: the model
implements the measured register set and the default stays the plain-storage
path of E9228.
"""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from tools.research import a6700_cp_dmac as dmac
from tools.research import a6700_cp_run as cp

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700-cp.c"
LIST_ADDR = 0x011DFA00   # the guest's own command-list buffer (E9239 section 4.2)
SRC = 0x02000000         # a CP DRAM payload address
PULL_DST = 0x00100000    # a legal bank-B destination
PAYLOAD = b"cp-dmac!"    # 8 bytes
ZERO_SHADOW = bytes(dmac.PEER_SIZE)


def publish(m: dmac.CpDmacModel, q: int = 0, entries=None) -> None:
    """Complete one real bank-A list on queue q (the three-copy ack shape
    reduced to its first copy plus the kind-6 terminator)."""
    if entries is None:
        m.local.write(SRC, PAYLOAD)
        entries = [(dmac.KIND_COPY, len(PAYLOAD), SRC, dmac.PEER_SLOT0),
                   (dmac.KIND_STOP, 0, LIST_ADDR, 0)]
    dmac.write_list(m.local, LIST_ADDR, entries)
    dmac.program(m, 0, q, LIST_ADDR)
    m.write(dmac.ISSUE[0], q)


def pull(m: dmac.CpDmacModel, q: int = 0, entries=None) -> None:
    """Complete one real bank-B pull on queue q."""
    m.peer[0x2020:0x2020 + len(PAYLOAD)] = PAYLOAD
    if entries is None:
        entries = [(dmac.KIND_COPY, len(PAYLOAD), 0x803F82020, PULL_DST),
                   (dmac.KIND_STOP, 0, LIST_ADDR, 0)]
    dmac.write_list(m.local, LIST_ADDR, entries)
    dmac.program(m, 1, q, LIST_ADDR)
    m.write(dmac.ISSUE[1], q)


class ResetTests(unittest.TestCase):
    def test_c1_reset_reads_zero_and_shadow_is_zero(self) -> None:
        # C1: a model that has done nothing looks idle: both status words, both
        # W1C words, both issue words, every kick and every slot word read 0.
        m = dmac.CpDmacModel()
        words = [0x4C, 0xA0, 0x58, 0xAC, 0x10, 0x30]
        words += [dmac.KICK[b] + 4 * q for b in range(2) for q in range(8)]
        words += [dmac.SLOT[b] + dmac.SLOT_STRIDE * q + off
                  for b in range(2) for q in range(8)
                  for off in (0x00, 0x04, 0x08, 0x1C, 0x20, 0xFC)]
        for w in words:
            self.assertEqual(m.read(w), 0, hex(w))
        self.assertEqual(bytes(m.peer), ZERO_SHADOW)
        self.assertFalse(m.irq_level)
        self.assertEqual(m.status, [0, 0])


class W1cTests(unittest.TestCase):
    def test_c2_clears_exactly_the_written_bits_and_is_never_stored(self) -> None:
        # C2: a W1C write clears exactly the written bits of the bank's status;
        # the clear value is never stored and reads of the word stay 0.
        m = dmac.CpDmacModel()
        publish(m, q=3)
        self.assertEqual(m.read(dmac.STATUS[0]), 1 << 3)
        m.write(dmac.CLEAR[0], 1 << 3)
        self.assertEqual(m.status[0], 0)
        publish(m, q=0)
        publish(m, q=5)
        self.assertEqual(m.status[0], (1 << 0) | (1 << 5))
        m.write(dmac.CLEAR[0], 1 << 0)      # exactly the written bit
        self.assertEqual(m.status[0], 1 << 5)
        m.write(dmac.CLEAR[0], 0xFFFFFFFF)  # any mask is accepted
        self.assertEqual(m.status[0], 0)
        self.assertTrue(any("clear bank A <- 0xffffffff" in line for line in m.log))
        # 0x00010001 is the q=0 instance of (1<<q)|(1<<(16+q)).
        publish(m, q=0)
        m.write(dmac.CLEAR[0], 0x00010001)
        self.assertEqual(m.status[0], 0)
        self.assertEqual(m.read(dmac.CLEAR[0]), 0)
        self.assertIn("read of unmodelled word +0x058 -> 0 (logged once)", m.log)
        self.assertEqual(m.log.count("read of unmodelled word +0x058 -> 0 (logged once)"), 1)

    def test_c2_bank_b_clear_word(self) -> None:
        m = dmac.CpDmacModel()
        pull(m, q=2)
        self.assertEqual(m.status[1], 1 << 2)
        m.write(dmac.CLEAR[1], (1 << 2) | (1 << 18))
        self.assertEqual(m.status[1], 0)
        self.assertFalse(m.irq_level)


class StatusTests(unittest.TestCase):
    def test_c3_status_bits_shape(self) -> None:
        # C3: bit q = done, bit 16+q = abort; bits 8..15 and 24..31 read 0.
        m = dmac.CpDmacModel()
        publish(m, q=5)
        bad = [(dmac.KIND_COPY, len(PAYLOAD), SRC, dmac.PEER_SLOT0),
               (7, 0, SRC, dmac.PEER_SLOT0)]          # kind 7 aborts on queue 2
        publish(m, q=2, entries=bad)
        self.assertEqual(m.read(dmac.STATUS[0]), (1 << 5) | (1 << 18))
        self.assertEqual(m.read(dmac.STATUS[0]), 0x00040020)
        self.assertEqual(m.status[0] & 0x0000FF00, 0)
        self.assertEqual(m.status[0] & 0xFF000000, 0)
        self.assertTrue(m.irq_level)

    def test_c3_status_writes_are_refused(self) -> None:
        # The census reads the status words only; a write changes nothing.
        m = dmac.CpDmacModel()
        publish(m)
        m.write(dmac.STATUS[0], 0xFFFFFFFF)
        self.assertEqual(m.status[0], 1)
        self.assertTrue(any("refused write of read-only status word +0x04c" in line
                            for line in m.log))


class UnmodelledTests(unittest.TestCase):
    def test_c4_unmodelled_words_refused_and_reads_zero_logged_once(self) -> None:
        # C4/C14: the enable/mask/error words and every gap outside the
        # measured set: writes change nothing, reads return 0, and each
        # (word, direction) is logged exactly once.
        m = dmac.CpDmacModel()
        for off in (0x000, 0x00C, 0x02C, 0x054, 0x0A8, 0x05C, 0x0B4, 0x090,
                    0x0C4, 0x148, 0x188, 0x1FC):
            before = len(m.log)
            m.write(off, 0xDEAD)
            self.assertEqual(m.read(off), 0, hex(off))
            self.assertEqual(len(m.log), before + 2, hex(off))
            m.write(off, 1)      # already seen: no second line
            m.read(off)
            self.assertEqual(len(m.log), before + 2, hex(off))
            self.assertIn(f"refused write of unmodelled word +0x{off:03x}", m.log[-2])
            self.assertIn(f"read of unmodelled word +0x{off:03x}", m.log[-1])

    def test_c4_unaligned_or_odd_size_accesses_are_refused(self) -> None:
        # [O] Every measured access is an aligned 4- or 8-byte word
        # (ldr/str and the strd of the llp pair).
        m = dmac.CpDmacModel()
        self.assertEqual(m.read(0x12, size=2), 0)
        m.write(0x201, 1, size=1)
        self.assertEqual(m.status, [0, 0])
        self.assertEqual(m.read(0x11, size=1), 0)
        self.assertTrue(any("not an aligned 4/8-byte word" in line for line in m.log))


class KickTests(unittest.TestCase):
    def test_c5_kick_arms_only_and_never_transfers(self) -> None:
        m = dmac.CpDmacModel()
        m.write(dmac.KICK[0], 1)
        self.assertTrue(m.armed[0][0])
        self.assertEqual(m.read(dmac.KICK[0]), 1)   # the stored armed bit
        self.assertEqual(m.status, [0, 0])
        self.assertEqual(bytes(m.peer), ZERO_SHADOW)
        self.assertTrue(any("kick bank A q 0 -> armed (no transfer)" in line
                            for line in m.log))
        # A kick value other than 1 is not produced by this firmware.
        m.write(dmac.KICK[0] + 4, 2)
        self.assertFalse(m.armed[0][1])
        self.assertTrue(any("the firmware writes 1 only" in line for line in m.log))

    def test_c6_transfer_starts_only_on_the_issue_write(self) -> None:
        # C6: the control word, the kick and the llp never start anything.
        m = dmac.CpDmacModel()
        m.local.write(SRC, PAYLOAD)
        dmac.write_list(m.local, LIST_ADDR,
                        [(dmac.KIND_COPY, len(PAYLOAD), SRC, dmac.PEER_SLOT0),
                         (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        dmac.program(m, 0, 0, LIST_ADDR)
        self.assertEqual(bytes(m.peer), ZERO_SHADOW)
        self.assertEqual(m.status, [0, 0])
        m.write(dmac.ISSUE[0], 0)
        self.assertEqual(bytes(m.peer[0x20:0x28]), PAYLOAD)

    def test_c7_inline_and_unprogrammed_control_never_half_execute(self) -> None:
        # C7: control == 8 is the inline form this link never uses; the model
        # refuses it (no done, no abort, no copy) instead of half-executing.
        m = dmac.CpDmacModel()
        m.write(dmac.KICK[0], 1)
        m.write(dmac.SLOT[0] + 0x08, 8)            # transfer_size
        m.write(dmac.SLOT[0] + 0x0C, SRC)          # sar_lo
        m.write(dmac.SLOT[0] + 0x14, 0x03F80020)   # dar_lo
        m.write(dmac.SLOT[0], 8)                   # control last
        m.write(dmac.ISSUE[0], 0)
        self.assertEqual(m.status[0], 0)
        self.assertEqual(bytes(m.peer), ZERO_SHADOW)
        self.assertTrue(any("is not the list form 0x300" in line for line in m.log))
        # A never-programmed slot (control 0) is refused the same way.
        m.write(dmac.KICK[1], 1)
        m.write(dmac.ISSUE[1], 0)
        self.assertEqual(m.status[1], 0)
        self.assertTrue(any("control 0x00000000 is not the list form" in line
                            for line in m.log))


class ExecutorTests(unittest.TestCase):
    def test_c8_kind1_copies_kind9_breaks_kind6_stops(self) -> None:
        m = dmac.CpDmacModel()
        m.local.write(SRC, b"AAAABBBBCCCCDDDD")
        entries = [(dmac.KIND_COPY, 8, SRC, dmac.PEER_SLOT0),
                   (dmac.KIND_LAST_COPY, 8, SRC + 8, dmac.PEER_SLOT0 + 8),
                   (dmac.KIND_STOP, 0, LIST_ADDR, 0),
                   (dmac.KIND_COPY, 8, SRC + 16, dmac.PEER_SLOT0 + 16)]
        dmac.write_list(m.local, LIST_ADDR, entries)
        dmac.program(m, 0, 0, LIST_ADDR)
        m.write(dmac.ISSUE[0], 0)
        self.assertEqual(bytes(m.peer[0x20:0x28]), b"AAAABBBB")
        self.assertEqual(bytes(m.peer[0x28:0x30]), b"CCCCDDDD")
        # kind 9 breaks after its copy: the fourth entry never runs.
        self.assertEqual(bytes(m.peer[0x30:0x38]), bytes(8))
        self.assertEqual(m.status[0], 1)

    def test_c8_kind6_first_stops_with_no_copy(self) -> None:
        m = dmac.CpDmacModel()
        publish(m, entries=[(dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertEqual(bytes(m.peer), ZERO_SHADOW)
        self.assertEqual(m.status[0], 1)
        self.assertTrue(any("done bank A q 0: 0 entries, 0 bytes" in line
                            for line in m.log))

    def test_c8_executor_does_not_rely_on_the_three_entry_bound(self) -> None:
        m = dmac.CpDmacModel()
        m.local.write(SRC, bytes(range(256)) * 4)
        entries = [(dmac.KIND_COPY, 16, SRC + 16 * i, dmac.PEER_SLOT0 + 16 * i)
                   for i in range(5)]
        entries.append((dmac.KIND_STOP, 0, LIST_ADDR, 0))
        dmac.write_list(m.local, LIST_ADDR, entries)
        dmac.program(m, 0, 0, LIST_ADDR)
        m.write(dmac.ISSUE[0], 0)
        self.assertEqual(m.status[0], 1)
        for i in range(5):
            self.assertEqual(m.peer[0x20 + 16 * i:0x30 + 16 * i],
                             m.local.read(SRC + 16 * i, 16))
        self.assertTrue(any("done bank A q 0: 5 entries, 80 bytes" in line
                            for line in m.log))

    def test_executor_bad_kind_aborts(self) -> None:
        for kind in (0, 2, 7, 0x300, 0xFFFFFFFF):
            with self.subTest(kind=kind):
                m = dmac.CpDmacModel()
                publish(m, entries=[(kind, len(PAYLOAD), SRC, dmac.PEER_SLOT0),
                                     (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
                self.assertEqual(m.status[0], 1 << 16)
                self.assertEqual(bytes(m.peer), ZERO_SHADOW)
                self.assertTrue(any(f"abort bank A q 0: entry 0 kind {kind} is "
                                    "not 1, 9 or 6" in line for line in m.log))

    def test_executor_len_bounds(self) -> None:
        # len 0 and len > 0x100000 abort; the copy bound is 0x100000.
        for length, why in ((0, "len 0x0 is 0 or above"),
                            (0x100001, "len 0x100001 is 0 or above")):
            with self.subTest(length=length):
                m = dmac.CpDmacModel()
                publish(m, entries=[(dmac.KIND_COPY, length, SRC, dmac.PEER_SLOT0),
                                    (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
                self.assertEqual(m.status[0], 1 << 16)
                self.assertIn(why, m.log[-1])
        # 0x100000 passes the len rule but can never fit the 512 KiB peer
        # window, so the operand check refuses it (never clamped).
        m = dmac.CpDmacModel()
        publish(m, entries=[(dmac.KIND_COPY, 0x100000, SRC, dmac.PEER_SLOT0),
                            (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertEqual(m.status[0], 1 << 16)
        self.assertIn("is not the peer page set", m.log[-1])
        # The whole shadow is one legal copy: 0x80000 at peer offset 0.
        m = dmac.CpDmacModel()
        m.local.write(SRC, b"\x5a" * 0x80000)
        publish(m, entries=[(dmac.KIND_COPY, 0x80000, SRC, 0x803F80000),
                            (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertEqual(m.status[0], 1)
        self.assertEqual(m.peer[0], 0x5A)
        self.assertEqual(m.peer[-1], 0x5A)

    def test_executor_unterminated_list_aborts_at_the_cap(self) -> None:
        # [A] A list without a kind 6/9 terminator is malformed: the walk is
        # bounded (64 entries) and refuses without copying anything.
        m = dmac.CpDmacModel()
        entries = [(dmac.KIND_COPY, 8, SRC, dmac.PEER_SLOT0) for _ in range(100)]
        dmac.write_list(m.local, LIST_ADDR, entries)
        dmac.program(m, 0, 0, LIST_ADDR)
        m.write(dmac.ISSUE[0], 0)
        self.assertEqual(m.status[0], 1 << 16)
        self.assertEqual(bytes(m.peer), ZERO_SHADOW)
        self.assertIn("no kind 6/9 terminator within 64 entries", m.log[-1])

    def test_executor_list_outside_dram_aborts(self) -> None:
        for llp in (0x100000000, 0x0FFFFFF0, 0x0FFFFFFC):
            with self.subTest(llp=llp):
                m = dmac.CpDmacModel()
                dmac.program(m, 0, 0, llp)
                m.write(dmac.ISSUE[0], 0)
                self.assertEqual(m.status[0], 1 << 16)
                self.assertTrue(any("is outside CP DRAM" in line for line in m.log))


class BankRuleTests(unittest.TestCase):
    def test_c9_bank_a_requires_src_local_dst_peer(self) -> None:
        m = dmac.CpDmacModel()
        # Legal: the source may sit inside the CP's own ring pages (its data),
        # the destination must be the peer page set.
        m.local.write(0x03F83CE4, PAYLOAD)
        publish(m, entries=[(dmac.KIND_COPY, len(PAYLOAD), 0x03F83CE4,
                            dmac.PEER_SLOT0),
                           (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertEqual(bytes(m.peer[0x20:0x28]), PAYLOAD)
        self.assertEqual(m.status[0], 1)
        # A peer source is refused on bank A.
        publish(m, q=1, entries=[(dmac.KIND_COPY, len(PAYLOAD), dmac.PEER_SLOT0,
                                  dmac.PEER_SLOT0 + 0x40),
                                 (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertIn("entry 0 src 0x803f80020 is not CP DRAM", m.log[-1])
        # A local destination is the loopback refusal.
        publish(m, q=2, entries=[(dmac.KIND_COPY, len(PAYLOAD), SRC, 0x00100000),
                                 (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertIn("entry 0 dst 0x100000 is not the peer page set", m.log[-1])
        # A bare local-page address (no high word) is not a peer operand either.
        publish(m, q=3, entries=[(dmac.KIND_COPY, len(PAYLOAD), SRC, 0x03F80020),
                                 (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertIn("entry 0 dst 0x3f80020 is not the peer page set", m.log[-1])
        self.assertEqual(m.status[0], 1 | (1 << 17) | (1 << 18) | (1 << 19))

    def test_c10_bank_b_requires_src_peer_dst_local(self) -> None:
        m = dmac.CpDmacModel()
        m.peer[0x2020:0x2028] = PAYLOAD
        pull(m)
        self.assertEqual(m.local.read(PULL_DST, len(PAYLOAD)), PAYLOAD)
        # A local source is refused on bank B.
        pull(m, q=1, entries=[(dmac.KIND_COPY, len(PAYLOAD), SRC, PULL_DST + 0x100),
                              (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertIn("entry 0 src 0x2000000 is not the peer page set", m.log[-1])
        # A peer destination is refused on bank B.
        pull(m, q=2, entries=[(dmac.KIND_COPY, len(PAYLOAD), 0x803F82020,
                              dmac.PEER_SLOT0),
                             (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertIn("entry 0 dst 0x803f80020 is not CP DRAM", m.log[-1])

    def test_c10_bank_b_protected_destinations_are_refused(self) -> None:
        # C10/C16: a peer-supplied destination may never overlap guest-owned
        # structures; each refusal is logged with the structure's name.
        cases = (
            (0x03F80000, "ring pages"),
            (0x03FFFFFC, "ring pages"),
            (0x03FA3CE4, "ring pages"),
            (0x011DFA00, "command-list buffer"),
            (0x011DFA5C, "command-list buffer"),
            (0x011A729C, "DMAC config/context"),
            (0x011A7434, "DMAC config/context"),
            (0x016ADE20, "ring/send contexts and DMAC status table"),
            (0x016AE0C0, "ring/send contexts and DMAC status table"),
            (0x016AE23C, "ring/send contexts and DMAC status table"),
            (0x019CA558, "link flags"),
            (0x019CA570, "link flags"),
            (0x019CA577, "link flags"),
        )
        for dst, name in cases:
            with self.subTest(dst=dst):
                m = dmac.CpDmacModel()
                pull(m, entries=[(dmac.KIND_COPY, len(PAYLOAD), 0x803F82020,
                                  dst),
                                 (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
                before = m.local.read(dst, 4)
                self.assertEqual(m.status[1], 1 << 16, hex(dst))
                # the refusal copied nothing: the destination bytes are intact
                self.assertEqual(m.local.read(dst, 4), before)
                self.assertIn(f"overlaps the guest-owned {name}", m.log[-1])
        # A destination just outside every protected range is legal.
        m = dmac.CpDmacModel()
        m.peer[0x0:8] = PAYLOAD
        pull(m, entries=[(dmac.KIND_COPY, len(PAYLOAD), 0x803F80000, 0x04000000),
                         (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertEqual(m.status[1], 1)
        self.assertEqual(m.local.read(0x04000000, len(PAYLOAD)), PAYLOAD)

    def test_c11_refused_list_copies_nothing(self) -> None:
        # Entry 0 is legal, entry 1 is refused: no byte moves at all.
        m = dmac.CpDmacModel()
        m.local.write(SRC, PAYLOAD * 2)
        publish(m, entries=[(dmac.KIND_COPY, len(PAYLOAD), SRC, dmac.PEER_SLOT0),
                            (dmac.KIND_COPY, len(PAYLOAD), SRC + 8, 0x00100000),
                            (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertEqual(bytes(m.peer), ZERO_SHADOW)
        self.assertEqual(m.status[0], 1 << 16)
        self.assertTrue(any("abort bank A q 0: entry 1 dst 0x100000 is not the "
                            "peer page set 0x8_03f80000" in line
                            for line in m.log))
        self.assertTrue(any("no copy performed" in line for line in m.log))


class CompletionTests(unittest.TestCase):
    def test_c12_completion_sets_the_bank_bit_and_asserts_the_line(self) -> None:
        # C12: one bank per completion; the line stays up while any status
        # word is non-zero and drops only when both are clear.
        m = dmac.CpDmacModel()
        publish(m, q=2)
        self.assertEqual(m.status[0], 1 << 2)
        self.assertEqual(m.status[1], 0)
        self.assertTrue(m.irq_level)
        pull(m, q=0)
        self.assertEqual(m.status[1], 1)
        m.write(dmac.CLEAR[0], (1 << 2) | (1 << 18))
        self.assertTrue(m.irq_level)          # bank B still holds a bit
        m.write(dmac.CLEAR[1], 0x00010001)
        self.assertFalse(m.irq_level)
        self.assertTrue(any("clear bank B <- 0x00010001: status 0x00000000, "
                            "INTID 403 line 0" in line for line in m.log))

    def test_c13_second_issue_while_outstanding_is_refused(self) -> None:
        # C13: the guest serialises submits; a second issue while the queue's
        # completion is uncleared is refused, not queued, and works after W1C.
        m = dmac.CpDmacModel()
        publish(m, q=0)
        self.assertEqual(m.status[0], 1)
        m.local.write(SRC + 0x100, b"SECOND!")
        dmac.write_list(m.local, LIST_ADDR,
                        [(dmac.KIND_COPY, 7, SRC + 0x100, dmac.PEER_SLOT0 + 0x40),
                         (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        dmac.program(m, 0, 0, LIST_ADDR)
        m.write(dmac.ISSUE[0], 0)
        self.assertIn("refused issue bank A q 0: a completion is still "
                      "uncleared (no queueing)", m.log[-1])
        self.assertEqual(bytes(m.peer[0x60:0x67]), bytes(7))
        self.assertEqual(m.status[0], 1)
        m.write(dmac.CLEAR[0], 0x00010001)
        m.write(dmac.ISSUE[0], 0)
        self.assertEqual(bytes(m.peer[0x60:0x67]), b"SECOND!")
        self.assertEqual(m.status[0], 1)

    def test_c14_no_enable_gate_is_invented(self) -> None:
        # C14: the engine runs with no enable/mask word ever written, and a
        # write to one is inert (it neither enables nor disables anything).
        m = dmac.CpDmacModel()
        publish(m, q=0)
        pull(m, q=0)
        m.write(0x00C, 1)
        m.write(0x02C, 1)
        m.write(0x054, 0xFFFFFFFF)
        publish(m, q=1)
        self.assertEqual(m.status[0], (1 << 0) | (1 << 1))
        self.assertEqual(m.status[1], 1)
        self.assertTrue(any("refused write of unmodelled word +0x00c" in line
                            for line in m.log))

    def test_c15_bounds_are_refused(self) -> None:
        # C15: q is 0..7; a peer operand's high word must be 8 and its page
        # index 0..3; the kick word of a q >= 8 is not part of the file.
        m = dmac.CpDmacModel()
        m.write(dmac.ISSUE[0], 8)
        self.assertIn("refused issue bank A q 8: q is outside 0..7", m.log[-1])
        m.write(dmac.ISSUE[1], 0xFF)
        self.assertIn("refused issue bank B q 255: q is outside 0..7", m.log[-1])
        self.assertEqual(m.status, [0, 0])
        m.write(0x148, 1)                     # kick word of "q = 8": unmodelled
        self.assertIn("refused write of unmodelled word +0x148", m.log[-1])
        for dst in (0x80400000, 0x803F7FFFC, 0x403F80020, 0x903F80020):
            with self.subTest(dst=dst):
                m2 = dmac.CpDmacModel()
                publish(m2, entries=[(dmac.KIND_COPY, len(PAYLOAD), SRC, dst),
                                     (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
                self.assertEqual(m2.status[0], 1 << 16)
                self.assertIn("is not the peer page set", m2.log[-1])
        # An un-kicked queue refuses its issue outright.
        m3 = dmac.CpDmacModel()
        m3.write(dmac.ISSUE[0], 4)
        self.assertIn("refused issue bank A q 4: the queue was never kicked",
                      m3.log[-1])


class GuestOwnedTests(unittest.TestCase):
    def test_c16_model_never_writes_guest_owned_words(self) -> None:
        # C16: the link wait object, the submit lock, the doorbell shadows,
        # snd_init_done and the DMAC tables are the guest's; the model's own
        # traffic never touches them and no bank-B list can target them.
        m = dmac.CpDmacModel()
        publish(m)
        pull(m)
        for addr in range(0x019CA558, 0x019CA578, 4):
            self.assertEqual(m.local.read(addr, 4), b"\x00\x00\x00\x00", hex(addr))
        for addr in range(0x016AE0C0, 0x016AE240, 4):
            self.assertEqual(m.local.read(addr, 4), b"\x00\x00\x00\x00", hex(addr))
        m.write(dmac.CLEAR[0], 0x00010001)
        m.write(dmac.CLEAR[1], 0x00010001)
        pull(m, entries=[(dmac.KIND_COPY, len(PAYLOAD), 0x803F82020, 0x019CA560),
                         (dmac.KIND_STOP, 0, LIST_ADDR, 0)])
        self.assertEqual(m.status[1], 1 << 16)
        self.assertIn("overlaps the guest-owned link flags", m.log[-1])


class RunnerOptionTests(unittest.TestCase):
    def test_cp_dmac_model_option_is_opt_in_and_appended_last(self) -> None:
        base = cp.build_cmd(Path("/x.bin"), "on")[cp.build_cmd(Path("/x.bin"), "on").index("-M") + 1]
        self.assertNotIn("cp-dmac-model", base)
        cmd = cp.build_cmd(Path("/x.bin"), "on", 4, loader_exec=True,
                           timer_irq=True, dma_window=True, aif_window=True,
                           aif_window2=True, dmac_model=True)
        opts = cmd[cmd.index("-M") + 1]
        self.assertTrue(opts.endswith(",cp-aif-window2=on,cp-dmac-model=on"), opts)

    def test_cp_dmac_model_summary_field(self) -> None:
        # run() records the switch in summary.json; a stub QEMU binary is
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
                             "--no-hmp-sample", "--cp-dmac-model"])
            finally:
                cp.QBIN = orig
            data = json.loads((run / "summary.json").read_text())
        self.assertTrue(data["cp_dmac_model"])
        self.assertFalse(data["cp_aif_window"])
        self.assertFalse(data["cp_aif_window2"])
        opts = data["command"][data["command"].index("-M") + 1]
        self.assertIn(",cp-dmac-model=on", opts)


class MachineSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")

    def test_dmac_model_implements_the_measured_set(self) -> None:
        # The measured register file of E9239: issue +0x010/+0x030, status
        # +0x04C/+0xA0, W1C +0x58/+0xAC, kicks +0x128+4q/+0x168+4q, slot
        # blocks +0x200+0x200q/+0x300+0x200q, list control 0x300, INTID 403.
        self.assertIn("#define CP_DMAC_BASE       0xF6780000ULL", self.src)
        self.assertIn("#define CP_DMAC_INTID      403", self.src)
        self.assertIn("#define CP_DMAC_SPI        (CP_DMAC_INTID - 32)", self.src)
        self.assertIn("#define CP_DMAC_WINDOW     0x1200", self.src)
        self.assertIn("#define CP_DMAC_NQUEUE     8", self.src)
        self.assertIn("#define CP_DMAC_PEER_SIZE  0x80000ULL", self.src)
        self.assertIn("#define CP_DMAC_MAX_LEN    0x100000", self.src)
        for pair in ("w == 0x010 || w == 0x030", "w == 0x04c || w == 0x0a0",
                     "w == 0x058 || w == 0x0ac"):
            self.assertIn(pair, self.src)
        self.assertIn("w >= 0x128 && w < 0x148", self.src)
        self.assertIn("w >= 0x168 && w < 0x188", self.src)
        self.assertIn("w >= 0x200 && w < CP_DMAC_WINDOW", self.src)
        self.assertIn("!= 0x300", self.src)
        # The executor: kind 6 stops, kinds 1/9 copy, 9 breaks after its copy.
        self.assertIn("case 6:", self.src)
        self.assertIn("case 1:", self.src)
        self.assertIn("case 9:", self.src)
        # The peer translation and the loopback guard.
        self.assertIn(">> 32) != 8", self.src)
        self.assertIn("0x03F80000ULL", self.src)
        # The guest-owned structures a bank-B destination may not touch.
        for start in ("0x03F80000ULL", "0x011DFA00ULL", "0x011A729CULL",
                      "0x016ADE20ULL", "0x019CA558ULL"):
            self.assertIn(start, self.src)
        # The INTID 403 level line is wired through the GIC, like the timer.
        self.assertIn("qdev_get_gpio_in(gic, CP_DMAC_SPI)", self.src)
        self.assertIn("qemu_set_irq(s->irq, ", self.src)
        self.assertIn("s->status[0] != 0 || s->status[1] != 0", self.src)
        # Unmodelled words are answered 0 and logged once; nothing else is
        # invented.
        self.assertIn("unmodelled", self.src)

    def test_dmac_model_is_opt_in_and_default_keeps_plain_storage(self) -> None:
        # Default off keeps the byte-identical plain-storage path of E9228;
        # the model replaces the window only behind its own guard.
        self.assertIn("->dmac_model = false;", self.src)
        self.assertIn('object_class_property_add_bool(oc, "cp-dmac-model"', self.src)
        guard = self.src.index("if (s->dmac_model) {")
        model_call = self.src.index("cp_create_dmac_model(sysmem,", guard)
        plain = self.src.index('cp_create_regs(sysmem, "cp-pcie-dmac", '
                               '0xF6780000, 0x1000, false);', model_call)
        self.assertIn("} else {", self.src[model_call:plain])
        # The property description names the contract and its fail-closed rule.
        desc = self.src.index('object_class_property_set_description(oc, "cp-dmac-model"')
        self.assertIn("fail-closed", self.src[desc:desc + 800])


if __name__ == "__main__":
    unittest.main()
