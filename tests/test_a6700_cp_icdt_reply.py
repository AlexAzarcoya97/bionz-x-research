"""Source-level checks for the opt-in a6700 ``cp-icdt-reply`` machine property.

Same pattern as tests/test_a6700_cp_osd_reply.py: the machine source is read
(no QEMU process, firmware or camera input) and the parts a regression would
silently change are pinned:

  * the property is registered as a boolean, default off, and hard-errors
    without cp-peer, exactly like cp-dmm-reply;
  * the icdt.ko handle->extent resolve (dst 0x9061003C, len 0x28, type 0x2a,
    handle one of the two this model issued, all other bytes zero) is only
    classified under the flag, at stage 3;
  * the 0x802a reply keeps the 0x8020 single-extent field widths (u16 at
    +0x08/+0x0a, handle echo at +0x0c, extent u64 at +0x18, size at +0x20)
    and never invents the +0x10 word nothing reads;
  * the reply rides the single cp-peer publisher in the fixed order (ack,
    descriptor, tail, flag, doorbell);
  * the flag-off verdict is byte-identical to run ui-osd-213340: the alloc
    matcher's "icdt handle resolve 0x2a: not modelled" cp-dmm TRIPWIRE.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"


class CpIcdtReplyPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.init = _body(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_property_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-icdt-reply\",\s*"
            r"sony_a6700_get_cp_icdt_reply,\s*sony_a6700_set_cp_icdt_reply\);")
        self.assertIn("s->cp_icdt_reply = value",
                      _body(self.src, "static void sony_a6700_set_cp_icdt_reply("))
        self.assertIn("return s->cp_icdt_reply;",
                      _body(self.src, "static bool sony_a6700_get_cp_icdt_reply("))
        self.assertIn("bool cp_icdt_reply;", self.src)
        self.assertNotIn("cp_icdt_reply", _body(
            self.src, "static void sony_a6700_instance_init(Object *obj)"))

    def test_requires_cp_peer_like_cp_dmm_reply(self) -> None:
        guard = re.search(
            r"if \(ms->cp_icdt_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-icdt-reply requires cp-peer=on", self.init)
        self.assertIsNotNone(guard)
        self.assertIn("exit(1);", self.init[guard.start():guard.start() + 500])
        # The prerequisite is checked before the ring shadow is allocated.
        self.assertLess(guard.start(), self.init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        self.assertIn("cp->icdt_reply = ms->cp_icdt_reply;", self.init)
        self.assertIn("cp->icdt_reply && cp->stage < 3", self.init)
        self.assertLess(self.init.index("cp->icdt_reply && cp->stage < 3"),
                        self.init.index("migrate_add_blocker"))


class CpIcdtFlagOffTests(unittest.TestCase):
    """With the flag off every request keeps today's verdict, byte for byte."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_DMM_QID:",
                         "case A6700_CP_OPT_QID:")

    def test_icdt_classification_is_gated_on_the_flag(self) -> None:
        # The type-0x2a gate carries the flag: flag off means the block is
        # skipped entirely and the request falls through to the alloc rules.
        self.assertIn("if (s->icdt_reply && (r->w[0] & 0xFFFFU) =="
                      " A6700_CP_DMM_T_ICDT) {", self.case)
        gate = self.case.index("if (s->icdt_reply && (r->w[0] & 0xFFFFU)")
        self.assertLess(gate, self.case.index("if (!s->dmm_reply) {"))

    def test_flag_off_verdict_is_the_alloc_matcher_tripwire(self) -> None:
        # run ui-osd-213340 line 474: the 0x2a request with the flag off is
        # named by the alloc matcher, as a cp-dmm (not cp-icdt) tripwire.
        matcher = _body(self.src, "static bool a6700_cp_dmm_is_alloc(")
        self.assertIn('*why = "icdt handle resolve 0x2a: not modelled";',
                      matcher)
        # The default DMM refusal text and its guard keep their order.
        text = "DMM 0x9061003C: reply is a separate opt-in, not modelled"
        self.assertIn(text, self.case)
        self.assertLess(self.case.index("if (!s->dmm_reply) {"),
                        self.case.index(text))
        # Nothing in the DMM case acks: a refusal is the only flag-off act.
        self.assertNotIn("return A6700_CP_ACT_ACK", self.case)


class CpIcdtDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.matcher = _body(cls.src, "static bool a6700_cp_icdt_is_resolve(")
        cls.reply = _body(cls.src, "static void a6700_cp_icdt_build_reply(")
        cls.case = _case(
            _body(cls.src, "static A6700CpAct a6700_cp_classify("),
            "case A6700_CP_DMM_QID:", "case A6700_CP_OPT_QID:")

    def test_request_match_is_byte_exact(self) -> None:
        self.assertIn("r->len != A6700_CP_DMM_REQ_LEN", self.matcher)
        # The match is against a fresh full 0x28-byte read of validated AP
        # DRAM, not the 32-byte generic decode prefix kept in r->raw.
        self.assertIn("uint8_t got[A6700_CP_DMM_REQ_LEN]", self.matcher)
        self.assertIn("a6700_cp_read(s->as, r->pa, got, sizeof(got))",
                      self.matcher)
        self.assertIn("stw_le_p(want + 0x00, A6700_CP_DMM_T_ICDT)", self.matcher)
        # Every byte except the echoed handle must be zero.
        self.assertIn("stl_le_p(want + 0x08, ldl_le_p(got + 0x08))", self.matcher)
        self.assertIn("memcmp(got, want, sizeof(want))", self.matcher)
        # Only the two handles this model issued are answerable.
        self.assertIn("handle == A6700_CP_DMM_HANDLE ||"
                      " handle == A6700_CP_DMM_HANDLE + 1", self.matcher)

    def test_wrong_shapes_are_named_tripwires(self) -> None:
        for why in ("icdt resolve 0x2a with bytes other than the decoded",
                    "icdt resolve 0x2a for a handle this model never issued",
                    "unmodelled DMM request type",
                    "DMM request len is not 0x28"):
            self.assertIn(why, self.matcher)

    def test_constants_match_the_decoded_contract(self) -> None:
        for name, value in (
            ("A6700_CP_DMM_QID", "0x9061003CU"),
            ("A6700_CP_DMM_T_ICDT", "0x2AU"),
            ("A6700_CP_ICDT_T_REPLY", "0x802AU"),
            ("A6700_CP_DMM_REQ_LEN", "0x28U"),
            ("A6700_CP_DMM_REPLY_LEN", "0x28U"),
            ("A6700_CP_DMM_HANDLE", "0x8001U"),
            ("A6700_CP_DMM_EXTENT", "0x39F00000ULL"),
            # E9249: the shared extent must hold the measured 0x140000-byte
            # OSD transfer, so both the 0x8020 alloc reply and the 0x802a
            # resolve reply return 2 MiB (was the first [A] 0x80000).
            ("A6700_CP_DMM_EXT_SIZE", "0x200000U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")

    def test_reply_field_widths(self) -> None:
        self.assertIn("memset(out, 0, A6700_CP_DMM_REPLY_LEN)", self.reply)
        self.assertIn("stw_le_p(out + 0x00, A6700_CP_ICDT_T_REPLY)", self.reply)
        self.assertIn("stw_le_p(out + 0x02, 0)", self.reply)
        self.assertIn("stw_le_p(out + 0x06, lduw_le_p(r->raw + 0x14))", self.reply)
        self.assertIn("stw_le_p(out + 0x08, 1)", self.reply)
        self.assertIn("stw_le_p(out + 0x0a, 0)", self.reply)
        self.assertIn("stl_le_p(out + 0x0c, ldl_le_p(r->raw + 0x08))", self.reply)
        self.assertIn("stq_le_p(out + 0x18, A6700_CP_DMM_EXTENT)", self.reply)
        self.assertIn("stl_le_p(out + 0x20, A6700_CP_DMM_EXT_SIZE)", self.reply)
        # u16 fields, not the u32 stores that clobbered the handle in the
        # superseded section 8 sketch.
        self.assertNotIn("stl_le_p(out + 0x08", self.reply)
        self.assertNotIn("stl_le_p(out + 0x0a", self.reply)
        self.assertNotIn("stq_le_p(out + 0x06", self.reply)
        # A u32/u64 at +0x06 would clobber the extent count at +0x08.
        self.assertNotIn("stl_le_p(out + 0x06", self.reply)

    def test_reply_golden_store_block_is_ordered_and_complete(self) -> None:
        # The exact ordered store block of the decoded 0x802a reply; a store
        # moved, dropped or inserted anywhere in this list fails here.
        block = (
            "stw_le_p(out + 0x00, A6700_CP_ICDT_T_REPLY)",
            "stw_le_p(out + 0x02, 0)",
            "stw_le_p(out + 0x06, lduw_le_p(r->raw + 0x14))",
            "stw_le_p(out + 0x08, 1)",
            "stw_le_p(out + 0x0a, 0)",
            "stl_le_p(out + 0x0c, ldl_le_p(r->raw + 0x08))",
            "stq_le_p(out + 0x18, A6700_CP_DMM_EXTENT)",
            "stl_le_p(out + 0x20, A6700_CP_DMM_EXT_SIZE)",
        )
        pos = -1
        for store in block:
            nxt = self.reply.index(store, pos + 1)
            self.assertLess(pos, nxt, f"store block out of order at {store}")
            pos = nxt
        # The decoded never-written offsets stay unwritten: +0x10 because
        # nothing on the AP side reads it (no unit echo is invented), and
        # +0x04/+0x14/+0x1c/+0x24 because the reply buffer is zeroed first.
        for off in ("0x04", "0x10", "0x14", "0x1c", "0x24"):
            self.assertNotRegex(
                self.reply, rf"(stl|stw|stq|stb)_le_p\(out \+ {re.escape(off)},")

    def test_dispatch_is_stage3_and_refuses_without_a_reply_qid(self) -> None:
        self.assertIn("if (s->stage < 3) {", self.case)
        self.assertIn("ICDT 0x9061003C recognised; reply is stage 3", self.case)
        self.assertIn("r->src == 0", self.case)
        self.assertIn("icdt resolve with reply qid 0 (nowhere ", self.case)
        # Exactly one answer verdict, inside the flag-gated block.
        self.assertEqual(self.case.count("return A6700_CP_ACT_ICDT;"), 1)
        gate = self.case.index("if (s->icdt_reply && (r->w[0] & 0xFFFFU)")
        ret = self.case.index("return A6700_CP_ACT_ICDT;")
        self.assertLess(gate, ret)
        # The whole classify has no second ICDT answer path.
        classify = _body(self.src, "static A6700CpAct a6700_cp_classify(")
        self.assertEqual(classify.count("return A6700_CP_ACT_ICDT;"), 1)
        # A 0x2a with any other shape is a named tripwire, never an ack.
        self.assertIn("r->icdt_tripwire = true;", self.case)
        self.assertNotIn("return A6700_CP_ACT_ACK", self.case)


class CpIcdtPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_reply_reuses_the_single_cp_peer_publisher(self) -> None:
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertIn("act == A6700_CP_ACT_ICDT ||", need)
        self.assertEqual(self.src.count("need_msg = act =="), 1)
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)
        self.assertEqual(self.src.count("a6700_cp_peer_put32(s, page, "
                                        "A6700_CP_SLOTS + 4, new_tail)"), 1)

    def test_build_branch_matches_the_contract(self) -> None:
        start = self.page.index("} else if (act == A6700_CP_ACT_ICDT) {\n"
                                "                m->len")
        branch = self.page[start:self.page.index("} else {", start)]
        self.assertIn("m->len = A6700_CP_DMM_REPLY_LEN;", branch)
        self.assertIn("m->src = A6700_CP_DMM_QID;", branch)
        self.assertIn("a6700_cp_icdt_build_reply(m->data, &r);", branch)
        # The reply destination is the request's src (the resolver's dynamic
        # id); the branch never rewrites m->dst.
        self.assertNotIn("m->dst =", branch)
        self.assertIn("m->dst = r.src;", self.page)

    def test_replied_log_line_counts_the_answer(self) -> None:
        log = self.page.index("replied ICDT resolve")
        self.assertIn("s->icdt_replies++;", self.page)
        self.assertIn("s->seen_icdt = true;", self.page)
        # The reply log comes after the shared descriptor/tail publication.
        self.assertLess(self.page.index("stq_le_p(md, ppa);"), log)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-icdt TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("s->icdt_why_seen[w] == r.why", self.page)
        self.assertIn("no ack, no reply, request stays", self.page)

    def test_scan_line_and_heartbeat_are_flag_gated(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_DMM_QID && s->icdt_reply &&"
                      " !s->seen_icdt", scan)
        self.assertIn("ICDT resolve request (dst ", scan)
        self.assertIn("cp-icdt-reply=on", scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->icdt_reply) {")
        self.assertLess(guard, tick.index('" icdt replies %u trips %u"'))
        # Flag off leaves the heartbeat line exactly as it was.
        self.assertLess(tick.index("dmm"), guard)

    def test_contract_comment_pins_the_source(self) -> None:
        comment = self.src[self.src.index("cp-icdt-reply=on (E9248"):
                           self.src.index("#define A6700_CP_ICDT_T_REPLY")]
        for token in (
                "interchip_transfer_async",
                "osal_dynamic_id(0x2a,",
                "0x828261CD",
                "ui-osd-213340",
                "type 0x802a with s16[+0x02] == 0",
                "u16[+0x08] = extent count",
                "dedupe key is the ring slot",
                "Unbounded by design",
                "stage 3 only",
                "not modelled"):
            self.assertIn(token, comment)


if __name__ == "__main__":
    unittest.main()
