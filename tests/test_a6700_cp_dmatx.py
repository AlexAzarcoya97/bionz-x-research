"""Source-level checks for the opt-in a6700 ``cp-dmatx`` machine property.

E9249 decoded the AP -> CP OSD data transfer that follows the icdt ``0x2a``
handle resolve: ``interchip_transfer_async`` submits ``pcidma_transfer_async``
for channel 0, bank A, **queue 5**, slot command ``0x300`` (a dw-edma v0
command list), source AP DMM RAM, destination the CP-side extent the ``0x2a``
reply issued.  ``run-cp-icdt1`` never reached it because the model's ``0x80000``
CP extent failed the guest's own ``interchip_dmm_size_check`` against the
measured ``0x140000`` transfer, and ``a6700_pciedma_peer_issue`` refused every
``q != 0`` thereafter.

The a6700 machine has no C unit-test harness, so these tests read the machine
source (the same pattern as tests/test_a6700_cp_icdt_reply.py) and pin:

  * the property is a boolean, default off, requires cp-icdt-reply and cp-peer,
    and is stage 3 only;
  * the shared CP extent is large enough for the measured transfer in BOTH the
    alloc (0x8020) and resolve (0x802a) replies, from one constant;
  * the queue-5 gate runs before the unchanged ``q != 0`` refusal, so the
    flag-off machine is byte-identical;
  * only the decoded list shape is accepted (kind 1 data, last data kind 9,
    kind-6 link whose llp is the list PA, dst linear from the replied extent,
    src readable AP DRAM, sum within the extent);
  * a refusal copies nothing and the caller sets error bit 16+q, a success
    copies into the stub-private CP-side shadow and sets done bit q;
  * the extent triple is recorded from the reply the model published;
  * the first list, the copy receipt and the heartbeat counters are present.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"
AP_RAM_BASE = 0x400000000
AP_RAM_SIZE = 4 * 1024 * 1024 * 1024


class CpDmatxPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.init = _body(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_property_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-dmatx\",\s*"
            r"sony_a6700_get_cp_dmatx,\s*sony_a6700_set_cp_dmatx\);")
        self.assertIn("s->cp_dmatx = value",
                      _body(self.src, "static void sony_a6700_set_cp_dmatx("))
        self.assertIn("return s->cp_dmatx;",
                      _body(self.src, "static bool sony_a6700_get_cp_dmatx("))
        self.assertIn("bool cp_dmatx;", self.src)
        # A QOM bool is zero-initialised; instance_init must not turn it on.
        self.assertNotIn("cp_dmatx", _body(
            self.src, "static void sony_a6700_instance_init(Object *obj)"))

    def test_requires_cp_icdt_reply_and_cp_peer(self) -> None:
        peer = re.search(
            r"if \(ms->cp_dmatx && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-dmatx requires cp-peer=on", self.init)
        self.assertIsNotNone(peer)
        self.assertIn("exit(1);", self.init[peer.start():peer.start() + 500])
        icdt = re.search(
            r"if \(ms->cp_dmatx && !ms->cp_icdt_reply\) \{\s*"
            r"error_report\(\"cp-dmatx requires cp-icdt-reply=on", self.init)
        self.assertIsNotNone(icdt)
        self.assertIn("exit(1);", self.init[icdt.start():icdt.start() + 500])
        # Both prerequisites are checked before the ring shadow is allocated.
        self.assertLess(peer.start(), self.init.index("migrate_add_blocker"))
        self.assertLess(icdt.start(), self.init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_stage_note_and_shadow(self) -> None:
        self.assertIn("cp->dmatx = ms->cp_dmatx;", self.init)
        self.assertIn("cp->dmatx && cp->stage < 3", self.init)
        self.assertLess(self.init.index("cp->dmatx && cp->stage < 3"),
                        self.init.index("migrate_add_blocker"))
        # The CP-side data shadow is host-private and sized to the extent.
        self.assertIn("if (cp->dmatx) {", self.init)
        self.assertIn("cp->dmatx_shadow = g_malloc0(A6700_CP_DMM_EXT_SIZE);",
                      self.init)
        # Neither the shadow nor any dmatx counter is in a vmstate.
        self.assertNotIn("dmatx", _body(
            self.src, "static const VMStateDescription"))


class CpDmatxExtentTests(unittest.TestCase):
    """Extent consistency: one constant feeds both replies (E9249 5.1)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.alloc = _body(cls.src, "static void a6700_cp_dmm_build_reply(")
        cls.resolve = _body(cls.src, "static void a6700_cp_icdt_build_reply(")

    def test_extent_is_the_measured_transfer_or_larger(self) -> None:
        m = re.search(r"#define A6700_CP_DMM_EXT_SIZE\s+0x([0-9A-Fa-f]+)U",
                      self.src)
        self.assertIsNotNone(m)
        size = int(m.group(1), 16)
        # E9249 3.2: run-cp-icdt1 printed size(140000) dma_size(80000).
        self.assertGreaterEqual(size, 0x140000)
        # [A] 2 MiB: one power-of-two step above the measured requirement and
        # still inside CP DmmCfg extent id 0x22 [0x39F00000, +0x6000000).
        self.assertEqual(size, 0x200000)
        base = int(re.search(
            r"#define A6700_CP_DMM_EXTENT\s+0x([0-9A-Fa-f]+)ULL",
            self.src).group(1), 16)
        self.assertEqual(base, 0x39F00000)
        self.assertLessEqual(base + size, 0x39F00000 + 0x6000000)

    def test_both_replies_use_the_same_extent(self) -> None:
        for reply in (self.alloc, self.resolve):
            self.assertIn("stq_le_p(out + 0x18, A6700_CP_DMM_EXTENT)", reply)
            self.assertIn("stl_le_p(out + 0x20, A6700_CP_DMM_EXT_SIZE)",
                          reply)
        # There is no second, resolve-only extent constant/address: the two
        # replies cannot drift apart.
        self.assertEqual(self.src.count("#define A6700_CP_DMM_EXTENT"),
                         1)
        self.assertEqual(self.src.count("#define A6700_CP_DMM_EXT_SIZE"),
                         1)

    def test_extent_triple_is_recorded_from_the_publish_path(self) -> None:
        page = _body(self.src, "static bool a6700_cp_peer_page(")
        self.assertIn("if (s->dmatx) {", page)
        self.assertIn("s->dmatx_ext_addr = ldq_le_p(m->data + 0x18);", page)
        self.assertIn("s->dmatx_ext_size = ldl_le_p(m->data + 0x20);", page)
        self.assertIn("s->dmatx_ext_valid = true;", page)
        # The record happens inside the ICDT reply branch, after the shared
        # publication built m->data.
        branch = page[page.index("} else if (act == A6700_CP_ACT_ICDT) {"):
                      page.index("replied ICDT resolve")]
        self.assertIn("dmatx_ext_addr", branch)


class CpDmatxGateTests(unittest.TestCase):
    """The queue-5 route is opt-in and the flag-off verdict is unchanged."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.peer = _body(cls.src, "static bool a6700_pciedma_peer_issue(")

    def test_queue_constant_and_gate_order(self) -> None:
        self.assertRegex(self.src,
                         r"#define A6700_PCIEDMA_CP_QUEUE\s+5\s")
        self.assertIn("cp->dmatx && cp->stage >= 3 && q =="
                      " A6700_PCIEDMA_CP_QUEUE", self.peer)
        gate = self.peer.index("cp->dmatx && cp->stage >= 3")
        self.assertLess(gate, self.peer.index(
            'why = "q != 0: not pcie-if (A5/B3)";'))
        self.assertIn("a6700_pciedma_dmatx_issue(s, bank, q, base, cmd);",
                      self.peer)

    def test_flag_off_refusal_is_the_unchanged_q_nonzero_text(self) -> None:
        # Both routing backends (peer and link) keep their refusal text; the
        # cp-dmatx gate never rewrites them.
        self.assertEqual(self.src.count('why = "q != 0: not pcie-if (A5/B3)";'),
                         2)
        self.assertIn('why = "q != 0: not pcie-if (A5/B3)";', self.peer)

    def test_only_channel0_bankA_queue5(self) -> None:
        dmatx = _body(self.src, "static bool a6700_pciedma_dmatx_issue(")
        self.assertIn("if (bank != 0) {", dmatx)
        self.assertIn("channel 0 bank B", dmatx)
        # The queue is checked by the only caller; the function itself is
        # specific to A6700_PCIEDMA_CP_QUEUE.
        self.assertIn("q=%u", dmatx)


class CpDmatxListTests(unittest.TestCase):
    """The decoded list shape is executed; everything else is refused."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.fn = _body(cls.src, "static bool a6700_pciedma_dmatx_issue(")
        cls.refuse = _body(cls.src, "static bool a6700_pciedma_dmatx_refuse(")

    def test_slot_command_and_list_location(self) -> None:
        self.assertIn("if (cmd != A6700_PCIEDMA_CMD_LIST) {", self.fn)
        self.assertIn("a6700_pciedma_reg64(s, base + 0x1C)", self.fn)
        self.assertIn("a6700_pciedma_in_ram(s, list, A6700_PCIEDMA_LIST_ENTRY *\n"
                      "                             A6700_PCIEDMA_LIST_MAX)",
                      self.fn)
        self.assertRegex(self.src,
                         r"#define A6700_PCIEDMA_CMD_LIST\s+0x300")
        self.assertRegex(self.src,
                         r"#define A6700_PCIEDMA_LIST_ENTRY\s+0x18")

    def test_requires_a_recorded_cp_extent(self) -> None:
        self.assertIn("!cp->dmatx_ext_valid || cp->dmatx_ext_size == 0", self.fn)
        self.assertIn("no 0x2a resolve reply has recorded a CP-side extent",
                      self.fn)

    def test_terminator_is_kind6_len0_llp_list(self) -> None:
        self.assertIn("e[nent - 1].len != 0 || e[nent - 1].src != list ||\n"
                      "        e[nent - 1].dst != 0", self.fn)
        self.assertIn("terminator is not {kind 6, len 0, llp = list PA, dst 0}",
                      self.fn)
        self.assertRegex(self.src, r"#define A6700_PCIEDMA_KIND_END\s+6")

    def test_last_data_entry_is_kind9_and_the_rest_kind1(self) -> None:
        self.assertRegex(
            self.src,
            r"#define A6700_PCIEDMA_KIND_LAST\s+"
            r"\(A6700_PCIEDMA_KIND_COPY \| 8\)")
        self.assertIn("uint32_t kind = i + 1 == ndata ? A6700_PCIEDMA_KIND_LAST\n"
                      "                                       : A6700_PCIEDMA_KIND_COPY;",
                      self.fn)
        self.assertIn("last data entry is not kind 9", self.fn)
        self.assertIn("data entry is not kind 1", self.fn)

    def test_dst_must_be_linear_from_the_replied_extent(self) -> None:
        # The 0x80000 three-entry "rewind" list the builder emits for a too
        # small extent must be refused, not executed onto one address.
        self.assertIn("e[i].dst != cp->dmatx_ext_addr + copied", self.fn)
        self.assertIn("dst is not the linear replied extent (rewind or ", self.fn)
        self.assertIn("data entries exceed the replied CP extent", self.fn)
        self.assertIn("(uint64_t)e[i].len > cp->dmatx_ext_size - copied", self.fn)

    def test_src_must_be_readable_ap_ram(self) -> None:
        self.assertIn("a6700_pciedma_in_ram(s, e[i].src, e[i].len)", self.fn)
        self.assertIn("src outside readable AP DRAM", self.fn)

    def test_no_copy_before_every_entry_is_validated(self) -> None:
        self.assertIn("Every entry validated: only now move bytes", self.fn)
        self.assertLess(self.fn.index("Every entry validated"),
                        self.fn.index("while (done < e[i].len)"))
        # The copy loop is the only writer; a refusal returns before it.
        self.assertEqual(self.fn.count("address_space_rw("), 1)
        self.assertEqual(self.fn.count("memcpy(sh + done, buf, n);"), 1)


class CpDmatxShadowTests(unittest.TestCase):
    """The destination is a CP-side host shadow, never AP DRAM."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.fn = _body(cls.src, "static bool a6700_pciedma_dmatx_issue(")

    def test_copy_targets_the_stub_shadow(self) -> None:
        self.assertIn("uint8_t *sh = cp->dmatx_shadow +"
                      " (e[i].dst - cp->dmatx_ext_addr);", self.fn)
        self.assertIn("memcpy(sh + done, buf, n);", self.fn)
        # The only guest-memory access is the source read (write = false).
        self.assertEqual(self.fn.count("address_space_rw("), 1)
        self.assertIn("address_space_rw(&address_space_memory, e[i].src + done,",
                      self.fn)
        self.assertIn("MEMTXATTRS_UNSPECIFIED, buf, n, false);", self.fn)
        # No AP-DRAM write to the CP extent, and no write to the list slot.
        self.assertNotIn("e[i].dst,", self.fn)
        self.assertNotIn("s->r[", self.fn)

    def test_shadow_bound_matches_the_extent(self) -> None:
        self.assertIn("cp->dmatx_shadow = g_malloc0(A6700_CP_DMM_EXT_SIZE);",
                      self.src)

    def test_first_shadow_bytes_are_the_copy_receipt(self) -> None:
        self.assertIn('"a6700-pciedma: cp-dmatx copied 0x%" PRIx64 " bytes into "',
                      self.fn)
        self.assertIn('the CP-side shadow at 0x%" PRIx64 "; first %u: %s',
                      self.fn)
        self.assertIn("MIN((uint32_t)A6700_PCIEDMA_DMATX_HDR, copied)", self.fn)


class CpDmatxCompletionTests(unittest.TestCase):
    """Completion and refusal use the existing done/error bits and INTID 198."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.issue = _body(cls.src, "static void a6700_pciedma_issue(")
        cls.write = _body(cls.src, "static void a6700_pciedma_write(")
        cls.fn = _body(cls.src, "static bool a6700_pciedma_dmatx_issue(")

    def test_caller_sets_done_or_error_bit_and_raises_the_line(self) -> None:
        self.assertIn("s->status[bank] |= ok ? BIT(q) : BIT(16 + q);", self.issue)
        self.assertIn("a6700_pciedma_update_irq(s);", self.issue)
        # The dmatx route returns true/false only; it never owns the status.
        self.assertNotIn("s->status[", self.fn)
        self.assertNotIn("qemu_set_irq", self.fn)
        # The engine is the existing INTID 198 line.
        self.assertRegex(self.src, r"#define A6700_PCIEDMA_INTID\s+198")

    def test_clear_is_w1c_only_on_the_ack_register(self) -> None:
        self.assertIn("if (word == A6700_PCIEDMA_ACK_A) {", self.write)
        self.assertIn("s->status[0] &= ~v;", self.write)
        self.assertIn("s->status[1] &= ~v;", self.write)
        self.assertIn("status is read-only", self.write)

    def test_refusals_set_error_bit_16_plus_q_via_the_caller(self) -> None:
        # a6700_pciedma_dmatx_refuse returns false; the caller's
        # ok ? BIT(q) : BIT(16 + q) is the error path.
        refuse = _body(self.src, "static bool a6700_pciedma_dmatx_refuse(")
        self.assertIn("cp->dmatx_refused++;", refuse)
        self.assertIn("return false;", refuse)
        self.assertIn("BIT(16 + q)", self.issue)


class CpDmatxLoggingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.fn = _body(cls.src, "static bool a6700_pciedma_dmatx_issue(")
        cls.peer = _body(cls.src, "static bool a6700_pciedma_peer_issue(")

    def test_first_list_is_logged_verbatim(self) -> None:
        self.assertIn("if (!cp->dmatx_list_logged) {", self.fn)
        self.assertIn("cp->dmatx_list_logged = true;", self.fn)
        self.assertIn('"a6700-pciedma: cp-dmatx route bank A q=%u: entries=%u "',
                      self.fn)
        self.assertIn('" [kind %u len 0x%x src 0x%" PRIx64 " dst 0x%"',
                      self.fn)
        self.assertIn('(ctransfers %u bytes 0x%" PRIx64 ")', self.fn)

    def test_counters_grow_per_accepted_transfer(self) -> None:
        self.assertIn("cp->ctransfers++;", self.fn)
        self.assertIn("cp->ctransfer_bytes += copied;", self.fn)

    def test_heartbeat_suffix_is_flag_gated(self) -> None:
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        self.assertIn("if (s->dmatx) {", tick)
        self.assertIn('" ctransfers %u bytes 0x%" PRIx64\n'
                      '                     " dmatx trips %u"', tick)
        guard = tick.index("if (s->dmatx) {")
        self.assertLess(tick.index("if (s->adf016a_reply) {"), guard)
        # Flag off leaves the heartbeat line exactly as it was.  E9267, E9274,
        # E9275/E9288 and E9307/E9310 appended the adf-async, img-set, img-401c,
        # adf-status and img-queue suffixes around dmatx, so imgq is the last
        # format argument.
        self.assertIn("imgset, img401c, adfstatus,\n"
                      "                     dmatx, imgq);", tick)

    def test_refusal_logs_one_line_per_class_and_counts(self) -> None:
        refuse = _body(self.src, "static bool a6700_pciedma_dmatx_refuse(")
        self.assertIn("cp->dmatx_why_seen[i] == why", refuse)
        self.assertIn('"a6700-pciedma: cp-dmatx REFUSE bank %c q=%u cmd=0x%x: "',
                      refuse)
        self.assertIn("(refused #%u)", refuse)


class CpDmatxRuleModelTests(unittest.TestCase):
    """A Python mirror of the C list predicate, pinned one-to-one.

    It documents the accepted shape and exercises the refusal classes the
    source pins above name.  It is a model of the rule, not the C code.
    """

    EXT_ADDR = 0x39F00000
    EXT_SIZE = 0x200000
    LIST_PA = AP_RAM_BASE + 0x1000
    SRC = AP_RAM_BASE + 0x2000
    Q = 5

    @classmethod
    def verdict(cls, entries, *, cmd=0x300, bank=0, q=5, list_pa=None,
                ext_addr=None, ext_size=None, step=0x18):
        ext_addr = cls.EXT_ADDR if ext_addr is None else ext_addr
        ext_size = cls.EXT_SIZE if ext_size is None else ext_size
        list_pa = cls.LIST_PA if list_pa is None else list_pa
        if bank != 0:
            return "bank"
        if cmd != 0x300:
            return "cmd"
        if not ext_size:
            return "no extent"
        if not (AP_RAM_BASE <= list_pa and
                list_pa - AP_RAM_BASE <= AP_RAM_SIZE - 0x18 * 4):
            return "list"
        link = [e for e in entries if e[0] == 6]
        if not link or entries[-1][0] != 6:
            return "terminator"
        if entries[-1] != (6, 0, list_pa, 0):
            return "terminator shape"
        data = entries[:-1]
        if not data:
            return "no data"
        copied = 0
        for i, (kind, length, src, dst) in enumerate(data):
            want = 9 if i + 1 == len(data) else 1
            if kind != want:
                return "kind"
            if length == 0:
                return "zero"
            if length > ext_size - copied:
                return "extent"
            if dst != ext_addr + copied:
                return "linear"
            if not (AP_RAM_BASE <= src and
                    src - AP_RAM_BASE <= AP_RAM_SIZE - length):
                return "src"
            copied += length
        return "ok"

    def test_single_0x140000_entry_is_accepted(self) -> None:
        entries = [(9, 0x140000, self.SRC, self.EXT_ADDR),
                   (6, 0, self.LIST_PA, 0)]
        self.assertEqual(self.verdict(entries), "ok")

    def test_0x80000_rewind_shape_is_refused(self) -> None:
        entries = [(1, 0x80000, self.SRC, self.EXT_ADDR),
                   (1, 0x80000, self.SRC + 0x80000, self.EXT_ADDR),
                   (9, 0x40000, self.SRC + 0x100000, self.EXT_ADDR),
                   (6, 0, self.LIST_PA, 0)]
        self.assertEqual(self.verdict(entries), "linear")

    def test_foreign_destination_is_refused(self) -> None:
        entries = [(9, 0x1000, self.SRC, 0x10000000),
                   (6, 0, self.LIST_PA, 0)]
        self.assertEqual(self.verdict(entries), "linear")

    def test_last_data_must_be_kind9(self) -> None:
        entries = [(1, 0x140000, self.SRC, self.EXT_ADDR),
                   (6, 0, self.LIST_PA, 0)]
        self.assertEqual(self.verdict(entries), "kind")

    def test_missing_link_is_refused(self) -> None:
        entries = [(9, 0x140000, self.SRC, self.EXT_ADDR)]
        self.assertEqual(self.verdict(entries), "terminator")

    def test_link_llp_must_be_the_list(self) -> None:
        entries = [(9, 0x140000, self.SRC, self.EXT_ADDR),
                   (6, 0, self.LIST_PA + 0x18, 0)]
        self.assertEqual(self.verdict(entries), "terminator shape")

    def test_source_outside_ap_ram_is_refused(self) -> None:
        entries = [(9, 0x1000, 0x10000000, self.EXT_ADDR),
                   (6, 0, self.LIST_PA, 0)]
        self.assertEqual(self.verdict(entries), "src")

    def test_sum_must_fit_the_extent(self) -> None:
        entries = [(9, self.EXT_SIZE + 1, self.SRC, self.EXT_ADDR),
                   (6, 0, self.LIST_PA, 0)]
        self.assertEqual(self.verdict(entries), "extent")

    def test_bank_and_command_are_part_of_the_shape(self) -> None:
        entries = [(9, 0x140000, self.SRC, self.EXT_ADDR),
                   (6, 0, self.LIST_PA, 0)]
        self.assertEqual(self.verdict(entries, bank=1), "bank")
        self.assertEqual(self.verdict(entries, cmd=8), "cmd")


if __name__ == "__main__":
    unittest.main()
