"""Source-level checks for the opt-in a6700 ``cp-adf-async`` property.

Same pattern as tests/test_a6700_cp_adf_reply.py: the machine source is read
(no QEMU process, firmware or camera input) and the parts a regression would
silently change are pinned:

  * the property is a boolean, default off, stage 3 only, and hard-errors
    without cp-peer;
  * the 22-byte 0x92840747 cmd 0x0118 request is the only shape classified
    under the flag, and every field of the E9251 AS1 matcher is checked;
  * the completion is exactly 12 bytes with the four u16 header words at
    +0x00/+0x02/+0x04/+0x06 and the u32 status at +0x08;
  * the LOW send-ack is published before the HIGH completion, and the
    completion counter advances only after the shared publisher succeeded;
  * dedupe (no second completion per consumed descriptor) and the bound;
  * with the flag off the request keeps the existing cp-seq tripwire.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

# E9252 section 8 / E9259 section 9: the live request the boot head reaches.
LIVE_REQUEST = bytes.fromhex(
    "0d201801160001800301000000000000" "000100000100")

ADF_QID = 0x92840747


def _matches(raw: bytes, dst: int = ADF_QID) -> bool:
    """The E9251 section 9.1 AS1 matcher, transcribed from the pinned ranges.

    This mirrors the C predicate field for field so the decoded request can be
    exercised without a C harness.  The source pins below keep the two copies
    from drifting.
    """
    if dst != ADF_QID or len(raw) != 22:
        return False
    w0 = int.from_bytes(raw[0:4], "little")
    w1 = int.from_bytes(raw[4:8], "little")
    if w0 != 0x0118200D or w1 != 0x80010016:
        return False
    if raw[8] != 0x03:
        return False
    if raw[9] > 1 or raw[10] > 1 or raw[9] + raw[10] > 1:
        return False
    if any(raw[0x0B:0x11]):
        return False
    return (raw[0x11] <= 2 and raw[0x12] <= 2 and raw[0x13] <= 1 and
            raw[0x14] <= 2 and raw[0x15] <= 1)


class CpAdfAsyncPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.init = _body(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_property_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-adf-async\",\s*"
            r"sony_a6700_get_cp_adf_async,\s*"
            r"sony_a6700_set_cp_adf_async\);")
        self.assertIn("s->cp_adf_async = value",
                      _body(self.src,
                            "static void sony_a6700_set_cp_adf_async("))
        self.assertIn("return s->cp_adf_async;",
                      _body(self.src,
                            "static bool sony_a6700_get_cp_adf_async("))
        self.assertIn("bool cp_adf_async;", self.src)
        # Default off: instance_init does not touch the flag.
        self.assertNotIn("cp_adf_async", _body(
            self.src, "static void sony_a6700_instance_init(Object *obj)"))

    def test_requires_cp_peer_like_every_reply(self) -> None:
        guard = re.search(
            r"if \(ms->cp_adf_async && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-adf-async requires cp-peer=on", self.init)
        self.assertIsNotNone(guard)
        self.assertIn("exit(1);", self.init[guard.start():guard.start() + 500])
        # Checked before the ring shadow is allocated and snapshots blocked.
        self.assertLess(guard.start(), self.init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        self.assertIn("cp->adf_async = ms->cp_adf_async;", self.init)
        self.assertIn("cp->adf_async && cp->stage < 3", self.init)
        self.assertLess(self.init.index("cp->adf_async && cp->stage < 3"),
                        self.init.index("migrate_add_blocker"))
        note = self.init[self.init.index("cp->adf_async && cp->stage < 3"):]
        note = note[:note.index("\n                }")]
        self.assertIn("0x1118 completions stay disabled", note)

    def test_stage_three_only_in_the_classifier(self) -> None:
        case = _case(_body(self.src, "static A6700CpAct a6700_cp_classify("),
                     "case A6700_CP_SEQ_HDMI_QID:", "        default:")
        self.assertIn("if (s->adf_async && s->stage >= 3 &&", case)


class CpAdfAsyncMatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.matcher = _body(cls.src, "static bool a6700_cp_adf_async_is_request(")

    def test_constants_match_the_decoded_contract(self) -> None:
        for name, value in (
            ("A6700_CP_ADF_ASYNC_REQ_LEN", "22U"),
            ("A6700_CP_ADF_ASYNC_REPLY_LEN", "12U"),
            ("A6700_CP_ADF_ASYNC_W0", "0x0118200DU"),
            ("A6700_CP_ADF_ASYNC_W1", "0x80010016U"),
            ("A6700_CP_ADF_ASYNC_BODY8", "0x03U"),
            ("A6700_CP_ADF_ASYNC_CMP_CLASS", "0x200DU"),
            ("A6700_CP_ADF_ASYNC_CMP_CMD", "0x1118U"),
            ("A6700_CP_ADF_ASYNC_CMP_LEN", "0x000cU"),
            ("A6700_CP_ADF_ASYNC_CMP_FLAGS", "0x8001U"),
            ("A6700_CP_ADF_ASYNC_STATUS", "0U"),
            ("A6700_CP_ADF_ASYNC_BOUND", "16U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")
        # w0/w1 decode to the observed request bytes, and the u16 header words
        # decode to the observed completion bytes.
        self.assertEqual((0x0118200D).to_bytes(4, "little").hex(), "0d201801")
        self.assertEqual((0x80010016).to_bytes(4, "little").hex(), "16000180")
        self.assertEqual((0x200D).to_bytes(2, "little").hex(), "0d20")
        self.assertEqual((0x1118).to_bytes(2, "little").hex(), "1811")
        self.assertEqual((0x000C).to_bytes(2, "little").hex(), "0c00")
        self.assertEqual((0x8001).to_bytes(2, "little").hex(), "0180")

    def test_each_matcher_field_is_pinned(self) -> None:
        checks = (
            "r->dst != A6700_CP_ADF_QID",
            "r->len != A6700_CP_ADF_ASYNC_REQ_LEN",
            "r->rawlen < A6700_CP_ADF_ASYNC_REQ_LEN",
            "r->w[0] != A6700_CP_ADF_ASYNC_W0",
            "r->w[1] != A6700_CP_ADF_ASYNC_W1",
            "r->raw[8] != A6700_CP_ADF_ASYNC_BODY8",
            "r->raw[9] > 1",
            "r->raw[10] > 1",
            "(unsigned)r->raw[9] + r->raw[10] > 1",
            "r->raw[0x11] <= 2",
            "r->raw[0x12] <= 2",
            "r->raw[0x13] <= 1",
            "r->raw[0x14] <= 2",
            "r->raw[0x15] <= 1",
        )
        for check in checks:
            self.assertIn(check, self.matcher)
        # raw[0x0b..0x10] are zero: the loop bound is exact.
        self.assertIn("for (b = 0x0b; b <= 0x10; b++) {", self.matcher)
        self.assertIn("if (r->raw[b] != 0) {", self.matcher)
        # len 22 covers the whole body, so no AP DRAM re-read is needed and
        # no field is masked instead of compared.
        self.assertNotIn("a6700_cp_read", self.matcher)
        self.assertNotRegex(self.matcher, r"r->w\[[01]\]\s*&")
        self.assertNotIn("switch", self.matcher)

    def test_live_request_matches_and_near_misses_do_not(self) -> None:
        self.assertEqual(len(LIVE_REQUEST), 22)
        self.assertTrue(_matches(LIVE_REQUEST))
        # Header words.
        self.assertFalse(_matches(b"\x0d\x20\x19\x01" + LIVE_REQUEST[4:]))
        self.assertFalse(_matches(LIVE_REQUEST[:4] + b"\x17\x00\x01\x80" +
                                  LIVE_REQUEST[8:]))
        # raw[8] must be 3.
        self.assertFalse(_matches(LIVE_REQUEST[:8] + b"\x02" + LIVE_REQUEST[9:]))
        # raw[9] + raw[10] <= 1.
        both = bytearray(LIVE_REQUEST)
        both[9] = both[10] = 1
        self.assertFalse(_matches(bytes(both)))
        # raw[0x0b..0x10] must be zero.
        for off in range(0x0B, 0x11):
            bad = bytearray(LIVE_REQUEST)
            bad[off] = 1
            self.assertFalse(_matches(bytes(bad)), hex(off))
        # The five tail byte ranges.
        for off, limit in ((0x11, 2), (0x12, 2), (0x13, 1), (0x14, 2),
                           (0x15, 1)):
            bad = bytearray(LIVE_REQUEST)
            bad[off] = limit + 1
            self.assertFalse(_matches(bytes(bad)), hex(off))
        # Length and destination are exact.
        self.assertFalse(_matches(LIVE_REQUEST + b"\x00"))
        self.assertFalse(_matches(LIVE_REQUEST[:21]))
        self.assertFalse(_matches(LIVE_REQUEST, dst=0x92840748))

    def test_contract_comment_pins_the_source(self) -> None:
        comment = self.src[
            self.src.index("cp-adf-async=on (E9267; contract E9251"):
            self.src.index("#define A6700_CP_ADF_ASYNC_REQ_LEN")]
        for token in (
                "E9251", "E9252", "E9259",
                "vdf_set_panel_out", "0x34b81d8", "0x34b848c",
                "FUN_035acb20", "DAT_142640f8",
                "0d 20 18 11 0c 00 01 80 00 00 00 00",
                "mapper C", "0x0148", "NOT implemented",
                "Stage 3 only"):
            self.assertIn(token, comment)


class CpAdfAsyncCompletionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.builder = _body(cls.src,
                            "static void a6700_cp_adf_async_build_completion(")

    def test_completion_layout(self) -> None:
        self.assertIn("memset(out, 0, A6700_CP_ADF_ASYNC_REPLY_LEN)",
                      self.builder)
        block = (
            "stw_le_p(out + 0x00, A6700_CP_ADF_ASYNC_CMP_CLASS)",
            "stw_le_p(out + 0x02, A6700_CP_ADF_ASYNC_CMP_CMD)",
            "stw_le_p(out + 0x04, A6700_CP_ADF_ASYNC_CMP_LEN)",
            "stw_le_p(out + 0x06, A6700_CP_ADF_ASYNC_CMP_FLAGS)",
            "stl_le_p(out + 0x08, A6700_CP_ADF_ASYNC_STATUS)",
        )
        pos = -1
        for store in block:
            nxt = self.builder.index(store, pos + 1)
            self.assertLess(pos, nxt, f"store block out of order at {store}")
            pos = nxt
        # The status is the only 32-bit store; the header words are u16 stores
        # so they cannot clobber each other.
        self.assertEqual(
            len(re.findall(r"stl_le_p\(out \+", self.builder)), 1)
        for off in ("0x00", "0x02", "0x04", "0x06"):
            self.assertNotRegex(
                self.builder, rf"st[lq]_le_p\(out \+ {re.escape(off)},")

    def test_completion_bytes_match_the_contract(self) -> None:
        # Wire form: 0d 20 18 11 0c 00 01 80 00 00 00 00.
        expected = (b"\x0d\x20" + b"\x18\x11" + b"\x0c\x00" + b"\x01\x80" +
                    b"\x00\x00\x00\x00")
        self.assertEqual(len(expected), 12)
        self.assertEqual(expected.hex(), "0d2018110c00018000000000")


class CpAdfAsyncPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_reply_reuses_the_single_cp_peer_publisher(self) -> None:
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertIn("act == A6700_CP_ACT_ADF_ASYNC ||", need)
        self.assertEqual(self.src.count("need_msg = act =="), 1)
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)
        self.assertEqual(self.src.count("a6700_cp_peer_put32(s, page, "
                                        "A6700_CP_SLOTS + 4, new_tail)"), 1)

    def test_build_branch_matches_the_contract(self) -> None:
        start = self.page.index("} else if (act == A6700_CP_ACT_ADF_ASYNC) {\n"
                                "                m->len")
        branch = self.page[start:self.page.index("} else if (act == "
                                                 "A6700_CP_ACT_ICDT) {", start)]
        self.assertIn("m->len = A6700_CP_ADF_ASYNC_REPLY_LEN;", branch)
        self.assertIn("m->src = A6700_CP_ADF_QID;", branch)
        self.assertIn("a6700_cp_adf_async_build_completion(m->data);", branch)
        # The completion goes to the request's src (the ADF worker's global
        # qid); the branch never rewrites m->dst.
        self.assertNotIn("m->dst =", branch)
        self.assertIn("m->dst = r.src;", self.page)

    def test_ack_precedes_the_completion(self) -> None:
        ack = self.page.index("CP->AP ack of the request")
        fast = self.page.index("peer ack ch %u mode %u")
        build = self.page.index("a6700_cp_adf_async_build_completion(m->data)")
        log = self.page.index("replied ADF async 0x1118 completion")
        head = self.page.index("p->cp_head_hi = (head + 1) % A6700_CP_RING_N;")
        self.assertLess(ack, fast)
        self.assertLess(fast, build)
        self.assertLess(build, log)
        # The consumed-descriptor index advances only after the completion.
        self.assertLess(log, head)
        # The completion is published by the shared descriptor/tail writer,
        # after the ack block, in one place.
        self.assertLess(ack, self.page.index("stq_le_p(md, ppa);"))

    def test_dedupe_and_bound(self) -> None:
        # One consumed descriptor advances the head exactly once, at the very
        # end of the loop iteration, so a room-failure retry cannot publish a
        # second completion for the same descriptor.
        self.assertEqual(
            self.page.count("p->cp_head_hi = (head + 1) % A6700_CP_RING_N;"), 1)
        # The reply counter advances only after the successful publication.
        put = self.page.index("a6700_cp_peer_put32(s, page, A6700_CP_SLOTS + "
                              "4, new_tail)")
        self.assertLess(put, self.page.index("s->adf_async_replies++;"))
        # The bound is enforced before the act is returned.
        case = _case(_body(self.src, "static A6700CpAct a6700_cp_classify("),
                     "case A6700_CP_SEQ_HDMI_QID:", "        default:")
        gate = case.index("if (s->adf_async && s->stage >= 3 &&")
        start = case.index("if (s->adf_async_replies >= "
                           "A6700_CP_ADF_ASYNC_BOUND) {")
        self.assertLess(gate, start)
        branch = case[start:case.index("return A6700_CP_ACT_ADF_ASYNC;")]
        self.assertIn("r->adf_async_tripwire = true;", branch)
        self.assertIn("break;", branch)
        self.assertIn("bounded at 16", branch)
        # The only answer verdict of this gate is the completion act.
        self.assertNotIn("return A6700_CP_ACT_REFUSE;",
                         case[gate:case.index("return A6700_CP_ACT_ADF_ASYNC;")])
        # src 0 is a named refusal, not a fabricated delivery to qid 0.
        src0 = case.index("if (r->src == 0) {", gate)
        self.assertLess(src0, start)
        src0_branch = case[src0:start]
        self.assertIn("r->adf_async_tripwire = true;", src0_branch)
        self.assertIn("nowhere to ", src0_branch)
        self.assertIn("publish the 0x1118 completion", src0_branch)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-adf-async TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("s->adf_async_why_seen[w] == r.why", self.page)
        self.assertIn("no ack, no completion, request ", self.page)
        self.assertIn("stays queued", self.page)

    def test_scan_line_and_heartbeat_are_flag_gated(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_ADF_QID && !s->seen_adf_async &&",
                      scan)
        self.assertIn("ldl_le_p(d + 0x08) == A6700_CP_ADF_ASYNC_REQ_LEN",
                      scan)
        self.assertIn("s->adf_async", scan)
        self.assertIn("ADF request (dst 0x92840747, len %u) ", scan)
        self.assertIn("queued: ch %u mode %u pending slot", scan)
        self.assertIn("cp-adf-async=on", scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->adf_async) {")
        self.assertLess(guard, tick.index('" adf async replies %u trips "'))


class CpAdfAsyncFlagOffTests(unittest.TestCase):
    """With the flag off the 0x0118 keeps the existing cp-seq verdict."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_SEQ_HDMI_QID:",
                         "        default:")

    def test_classification_is_gated_on_the_flag(self) -> None:
        gate = self.case.index("if (s->adf_async && s->stage >= 3 &&")
        # The gate precedes the shared cp-seq dispatch, so with the flag off
        # the 0x0118 falls into the unchanged seq tripwire.
        self.assertLess(gate, self.case.index("if (s->seq_reply && s->stage"))
        self.assertIn("a6700_cp_adf_async_is_request(r)", self.case)

    def test_exactly_one_answer_verdict(self) -> None:
        self.assertEqual(
            self.classify.count("return A6700_CP_ACT_ADF_ASYNC;"), 1)
        # A non-matching 0x0118 shape never acks from this case.
        self.assertNotIn("return A6700_CP_ACT_ACK", self.case)

    def test_flag_off_verdict_is_the_seq_tripwire(self) -> None:
        shape = _body(self.src, "static A6700CpAct a6700_cp_seq_shape(")
        # The seq tripwire text still owns every other 0x92840747 shape.
        self.assertIn("SEQ 0x92840747: not the adf_set_hdmi_format 0x032f row",
                      shape)
        for token in ("(data-returning, DMM-coupled, send-only and other cmds",
                      "are ", "not modelled)"):
            self.assertIn(token, shape)
        # No new shape branch was added to the seq table for 0x0118.
        start = self.src.index("static const A6700CpSeqRow a6700_cp_seq_rows[")
        table = self.src[start:self.src.index("\n};", start)]
        self.assertNotIn("0x0118", table)
        self.assertEqual(table.count(".name ="), 2)


if __name__ == "__main__":
    unittest.main()
