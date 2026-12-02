"""Source-level checks for the opt-in a6700 ``cp-adf-016a-reply`` property.

Same pattern as tests/test_a6700_cp_icdt_reply.py: the machine source is read
(no QEMU process, firmware or camera input) and the parts a regression would
silently change are pinned:

  * the property is registered as a boolean, default off, and hard-errors
    without cp-peer, exactly like the other reply properties;
  * the 8-byte 0x92840747 cmd 0x016a panelevf device info request is the only
    shape classified under the flag, only at stage 3; every other
    ``0x92840747`` shape keeps the existing cp-seq / generic / ADF verdict;
  * the reply is 0x12 bytes with the six decoded fields at the documented
    offsets and widths, each carrying the E9252 source label: panel 720x480,
    EVF 1024x768 (Sony ILCE-6700 published dot counts / 3), aspects 3 and 1;
  * the reply rides the single cp-peer publisher in the fixed order (ack,
    descriptor, tail, flag, doorbell) and goes to the request's src;
  * the tripwire runs before any ack and each reply request is bounded;
  * the scan line and the heartbeat suffix are flag-gated.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"


class CpAdf016aPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.init = _body(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_property_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-adf-016a-reply\",\s*"
            r"sony_a6700_get_cp_adf016a_reply,\s*"
            r"sony_a6700_set_cp_adf016a_reply\);")
        self.assertIn("s->cp_adf016a_reply = value",
                      _body(self.src,
                            "static void sony_a6700_set_cp_adf016a_reply("))
        self.assertIn("return s->cp_adf016a_reply;",
                      _body(self.src,
                            "static bool sony_a6700_get_cp_adf016a_reply("))
        self.assertIn("bool cp_adf016a_reply;", self.src)
        self.assertNotIn("cp_adf016a_reply", _body(
            self.src, "static void sony_a6700_instance_init(Object *obj)"))

    def test_requires_cp_peer_like_every_reply(self) -> None:
        guard = re.search(
            r"if \(ms->cp_adf016a_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-adf-016a-reply requires cp-peer=on", self.init)
        self.assertIsNotNone(guard)
        self.assertIn("exit(1);", self.init[guard.start():guard.start() + 500])
        # The prerequisite is checked before the ring shadow is allocated.
        self.assertLess(guard.start(), self.init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        self.assertIn("cp->adf016a_reply = ms->cp_adf016a_reply;", self.init)
        self.assertIn("cp->adf016a_reply && cp->stage < 3", self.init)
        self.assertLess(self.init.index("cp->adf016a_reply && cp->stage < 3"),
                        self.init.index("migrate_add_blocker"))


class CpAdf016aFlagOffTests(unittest.TestCase):
    """With the flag off 0x92840747 keeps today's verdict, byte for byte."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_SEQ_HDMI_QID:",
                         "default:")

    def test_classification_is_gated_on_the_flag(self) -> None:
        gate = self.case.index("if (s->adf016a_reply && s->stage >= 3 &&")
        # The gate precedes the shared cp-seq dispatch.
        self.assertLess(gate, self.case.index("if (s->seq_reply && s->stage"))
        # Flag off means the block is skipped and the seq/generic/ADF
        # verdicts below run unchanged.
        self.assertIn("a6700_cp_adf016a_is_request(r)", self.case)
        self.assertIn("ADF 0x92840747 (voice guidance playback not modelled)",
                      self.case)

    def test_exactly_one_answer_verdict(self) -> None:
        self.assertEqual(self.classify.count("return A6700_CP_ACT_ADF016A;"), 1)
        # Any other 0x92840747 shape never acks from this case.
        self.assertNotIn("return A6700_CP_ACT_ACK", self.case)


class CpAdf016aDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.matcher = _body(cls.src,
                            "static bool a6700_cp_adf016a_is_request(")
        cls.reply = _body(cls.src,
                          "static void a6700_cp_adf016a_build_reply(")

    def test_request_match_is_byte_exact(self) -> None:
        # dst 0x92840747, len 8; w0/w1 cover all eight payload bytes
        # (0d 20 6a 01 08 00 01 80), so no extra byte can pass.
        self.assertIn("r->dst == A6700_CP_ADF_QID", self.matcher)
        self.assertIn("r->len == A6700_CP_ADF016A_REQ_LEN", self.matcher)
        self.assertIn("r->rawlen >= A6700_CP_ADF016A_REQ_LEN", self.matcher)
        self.assertIn("r->w[0] == A6700_CP_ADF016A_W0", self.matcher)
        self.assertIn("r->w[1] == A6700_CP_ADF016A_W1", self.matcher)

    def test_constants_match_the_decoded_contract(self) -> None:
        for name, value in (
            ("A6700_CP_ADF016A_REQ_LEN", "8U"),
            ("A6700_CP_ADF016A_REPLY_LEN", "0x12U"),
            ("A6700_CP_ADF016A_W0", "0x016A200DU"),
            ("A6700_CP_ADF016A_W1", "0x80010008U"),
            ("A6700_CP_ADF016A_BOUND", "8U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")
        # w0/w1 decode to the observed request bytes
        self.assertEqual((0x016A200D).to_bytes(4, "little").hex(), "0d206a01")
        self.assertEqual((0x80010008).to_bytes(4, "little").hex(), "08000180")

    def test_sourced_geometry_values(self) -> None:
        # [A] Sony ILCE-6700 spec: EVF 2,359,296 dots / 3 = 786,432 =
        # 1024x768; LCD 1,036,800 dots / 3 = 345,600 = 720x480.
        self.assertEqual(2359296 // 3, 1024 * 768)
        self.assertEqual(1036800 // 3, 720 * 480)
        for name, value in (
            ("A6700_CP_PANEL_SIZE_X", "720U"),
            ("A6700_CP_PANEL_SIZE_Y", "480U"),
            ("A6700_CP_EVF_SIZE_X", "1024U"),
            ("A6700_CP_EVF_SIZE_Y", "768U"),
            ("A6700_CP_PANEL_ASPECT", "3U"),
            ("A6700_CP_EVF_ASPECT", "1U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")
        # Rejected neighbours must not appear as the chosen constants.
        self.assertNotRegex(self.src, r"#define A6700_CP_EVF_SIZE_X\s+640U")
        self.assertNotRegex(self.src, r"#define A6700_CP_PANEL_SIZE_X\s+1024U")

    def test_reply_field_widths_and_offsets(self) -> None:
        self.assertIn("memset(out, 0, A6700_CP_ADF016A_REPLY_LEN)", self.reply)
        block = (
            "stw_le_p(out + 0x08, A6700_CP_PANEL_SIZE_X)",
            "stw_le_p(out + 0x0a, A6700_CP_PANEL_SIZE_Y)",
            "stw_le_p(out + 0x0c, A6700_CP_EVF_SIZE_X)",
            "stw_le_p(out + 0x0e, A6700_CP_EVF_SIZE_Y)",
            "stb_p(out + 0x10, A6700_CP_PANEL_ASPECT)",
            "stb_p(out + 0x11, A6700_CP_EVF_ASPECT)",
        )
        pos = -1
        for store in block:
            nxt = self.reply.index(store, pos + 1)
            self.assertLess(pos, nxt, f"store block out of order at {store}")
            pos = nxt
        # u16 stores, never a u32 store that would clobber the next field.
        for off in ("0x08", "0x0a", "0x0c", "0x0e"):
            self.assertNotRegex(self.reply,
                                rf"st[lq]_le_p\(out \+ {re.escape(off)},")
        # The header word and unwritten offsets stay zero by the memset.
        for off in ("0x00", "0x02", "0x04", "0x06", "0x12"):
            self.assertNotRegex(
                self.reply,
                rf"(st[lwqb])_le?_p\(out \+ {re.escape(off)},")


class CpAdf016aPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_reply_reuses_the_single_cp_peer_publisher(self) -> None:
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertIn("act == A6700_CP_ACT_ADF016A ||", need)
        self.assertEqual(self.src.count("need_msg = act =="), 1)
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)
        self.assertEqual(self.src.count("a6700_cp_peer_put32(s, page, "
                                        "A6700_CP_SLOTS + 4, new_tail)"), 1)

    def test_build_branch_matches_the_contract(self) -> None:
        start = self.page.index("} else if (act == A6700_CP_ACT_ADF016A) {\n"
                                "                m->len")
        branch = self.page[start:self.page.index("} else if (act == "
                                                 "A6700_CP_ACT_ICDT) {", start)]
        self.assertIn("m->len = A6700_CP_ADF016A_REPLY_LEN;", branch)
        self.assertIn("m->src = A6700_CP_ADF_QID;", branch)
        self.assertIn("a6700_cp_adf016a_build_reply(m->data);", branch)
        # The reply destination is the request's src; the branch never
        # rewrites m->dst.
        self.assertNotIn("m->dst =", branch)
        self.assertIn("m->dst = r.src;", self.page)

    def test_replied_log_line_counts_the_answer(self) -> None:
        log = self.page.index("replied ADF 0x016a panelevf device")
        self.assertIn("s->adf016a_replies++;", self.page)
        self.assertIn("s->seen_adf016a = true;", self.page)
        # The reply log comes after the shared descriptor/tail publication.
        self.assertLess(self.page.index("stq_le_p(md, ppa);"), log)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-adf-016a TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("s->adf016a_why_seen[w] == r.why", self.page)
        self.assertIn("no ack, no reply, request stays", self.page)

    def test_scan_line_and_heartbeat_are_flag_gated(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_ADF_QID && !s->seen_adf016a &&",
                      scan)
        self.assertIn("s->adf016a_reply", scan)
        self.assertIn("ADF request (dst 0x92840747) queued: ch ", scan)
        self.assertIn("cp-adf-016a-reply=on", scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->adf016a_reply) {")
        self.assertLess(guard, tick.index('" adf-016a replies %u trips %u"'))
        # Flag off leaves the heartbeat line exactly as it was.
        self.assertLess(tick.index("if (s->icdt_reply) {"), guard)

    def test_contract_comment_pins_the_source(self) -> None:
        comment = self.src[self.src.index("cp-adf-016a-reply=on (E9252)"):
                           self.src.index("#define A6700_CP_ADF016A_REQ_LEN")]
        for token in (
                "E9248", "E9250",
                "0d 20 6a 01 08 00 01 80",
                "sequence_get_panelevf_device_info",
                "0x14f1", "0x14f2", "0x14f3", "0x14f4", "0x14f5",
                "2,359,296 dots", "1,036,800 dots",
                "1024 x 768", "720 x 480",
                "0 NONE, 1 4:3, 2 16:9, 3 3:2",
                "[A] DOCUMENTED",
                "Stage 3 only"):
            self.assertIn(token, comment)


if __name__ == "__main__":
    unittest.main()
