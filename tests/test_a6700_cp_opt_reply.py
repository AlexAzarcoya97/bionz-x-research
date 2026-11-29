"""Source-level checks for the opt-in a6700 ``cp-opt-reply`` machine property.

The a6700 machine has no C unit-test harness, and QEMU runs are owned by a
later phase, so the property cannot be exercised by booting the model here.
These tests read the machine source instead (the same pattern as
tests/test_a6700_cp_dmm_reply.py) and pin the parts a regression would
silently change:

  * the property is registered as a boolean and hard-errors without cp-peer;
  * the default 0x90280964 refusal stays byte-identical when the flag is off;
  * the three decoded request shapes (A, B, is_empty) match exactly, and any
    other shape is a visible tripwire that never acks;
  * is_empty_option_history is ack-only: no reply act is reachable from that
    shape (a reply would be consumed by the next waiter on the same qid);
  * the A/B reply field widths (+0x02 s16, +0x04 u32 vs byte, +0x08 u32) and
    the 12-byte length;
  * both replies reuse the single cp-peer publisher, which sets m->dst to the
    request's reply qid (w1), not the poison src;
  * the tripwire branch runs before any ack.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"


def _source() -> str:
    return MACHINE.read_text(encoding="utf-8")


def _body(text: str, signature: str) -> str:
    """Return the definition of `signature` up to its matching closing brace.

    Comment- and string-aware, so braces inside literals (the decoded
    {"0x0092015A", 1, 0, 0} refusal text) do not end the scan early.
    """
    start = text.index(signature)
    i = text.index("{", start)
    depth = 0
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if ch == "/" and nxt == "*":
            i = text.index("*/", i + 2) + 2
            continue
        if ch == "/" and nxt == "/":
            i = text.index("\n", i + 1) + 1
            continue
        if ch in "\"'":
            quote = ch
            i += 1
            while text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    raise AssertionError(f"unterminated definition: {signature}")


def _case(text: str, label: str, stop: str) -> str:
    start = text.index(label)
    return text[start:text.index(stop, start)]


class CpOptReplyPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()

    def test_property_is_a_boolean(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-opt-reply\",\s*"
            r"sony_a6700_get_cp_opt_reply,\s*sony_a6700_set_cp_opt_reply\);",
        )
        getter = _body(self.src, "static bool sony_a6700_get_cp_opt_reply(")
        setter = _body(self.src, "static void sony_a6700_set_cp_opt_reply(")
        self.assertIn("s->cp_opt_reply", getter)
        self.assertIn("s->cp_opt_reply = value", setter)

    def test_requires_cp_peer_with_a_hard_error(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        guard = re.search(
            r"if \(ms->cp_opt_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-opt-reply requires cp-peer=on", init)
        self.assertIsNotNone(guard)
        # The prerequisite is checked before the ring shadow is allocated.
        self.assertLess(guard.start(), init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        self.assertIn("cp->opt_reply = ms->cp_opt_reply;", init)
        self.assertIn("cp->opt_reply && cp->stage < 3", init)
        # The stage note names the property in the cp-dmm note's style.
        note = init[init.index("cp->opt_reply && cp->stage < 3"):]
        note = note[:note.index("\n                }")]
        self.assertIn("OPT replies stay disabled", note)


class CpOptReplyClassifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.opt_case = _case(cls.classify, "case A6700_CP_OPT_QID:",
                             "case A6700_CP_ADF_QID:")
        cls.shape = _body(cls.src, "static A6700CpAct a6700_cp_opt_shape(")

    def test_default_refusal_is_unchanged_when_the_flag_is_off(self) -> None:
        # Without the property the destination still falls to today's generic
        # refusal wording, and nothing is tripwired or acked.
        generic = _case(self.classify, "default:",
                        "\n        }\n    }\n    return A6700_CP_ACT_REFUSE;")
        why = "r->why = \"destination not in the allow-list\";"
        self.assertIn(why, generic)
        guard = self.opt_case.index("if (!s->opt_reply) {")
        self.assertLess(guard, self.opt_case.index(why))
        # The flag-off branch comes before the stage gate and the shape match.
        self.assertLess(guard, self.opt_case.index("if (s->stage < 3) {"))
        # It neither tripwires nor returns a reply act.
        off = self.opt_case[guard:self.opt_case.index("if (s->stage < 3) {")]
        self.assertNotIn("opt_tripwire", off)
        self.assertNotIn("A6700_CP_ACT_", off)

    def test_stage_three_only(self) -> None:
        self.assertIn("if (s->stage < 3) {", self.opt_case)
        self.assertLess(self.opt_case.index("if (s->stage < 3) {"),
                        self.opt_case.index("a6700_cp_opt_shape"))
        self.assertIn("return a6700_cp_opt_shape(s, r);", self.opt_case)

    def test_exact_request_a_and_b_shapes(self) -> None:
        self.assertIn("r->len != A6700_CP_OPT_REQ_LEN", self.shape)
        self.assertIn("r->w[1] != A6700_CP_OPT_REPLY_QID", self.shape)
        self.assertIn("r->w[0] == A6700_CP_OPT_A && !r->w[2] && !r->w[3]",
                      self.shape)
        self.assertIn("r->w[0] == A6700_CP_OPT_B && !r->w[2] && !r->w[3]",
                      self.shape)
        self.assertIn("return A6700_CP_ACT_OPT_A;", self.shape)
        self.assertIn("return A6700_CP_ACT_OPT_B;", self.shape)
        # A and B are matched before the send-only shape.
        self.assertLess(self.shape.index("A6700_CP_ACT_OPT_A"),
                        self.shape.index("A6700_CP_OPT_EMPTY"))
        self.assertLess(self.shape.index("A6700_CP_ACT_OPT_B"),
                        self.shape.index("A6700_CP_OPT_EMPTY"))

    def test_second_a_or_b_is_refused_without_a_reinit(self) -> None:
        self.assertIn("if (s->opt_a_replies) {", self.shape)
        self.assertIn("if (s->opt_b_replies) {", self.shape)
        self.assertIn("second OPT A", self.shape)
        self.assertIn("second OPT B", self.shape)
        self.assertIn("no re-init", self.shape)
        # Both second-request branches refuse before any reply act.
        for label, act in (("a", "A6700_CP_ACT_OPT_A"),
                           ("b", "A6700_CP_ACT_OPT_B")):
            start = self.shape.index("if (s->opt_%s_replies) {" % label)
            branch = self.shape[start:self.shape.index("return " + act + ";",
                                                      start)]
            self.assertIn("r->opt_tripwire = true;", branch)
            self.assertIn("return A6700_CP_ACT_REFUSE;", branch)

    def test_is_empty_is_ack_only(self) -> None:
        start = self.shape.index("if (r->w[0] == A6700_CP_OPT_EMPTY) {")
        branch = self.shape[start:]
        self.assertIn("return A6700_CP_ACT_ACK;", branch)
        # No reply act and no reply builder is reachable from this shape.
        self.assertNotIn("A6700_CP_ACT_OPT_A", branch)
        self.assertNotIn("A6700_CP_ACT_OPT_B", branch)
        self.assertNotIn("a6700_cp_opt_build_reply", self.shape)
        # It carries w2/w3 payload, so only w0/w1 are matched.
        head = self.shape[start:self.shape.index("return A6700_CP_ACT_ACK;")]
        self.assertNotIn("r->w[2]", head)
        self.assertNotIn("r->w[3]", head)

    def test_unknown_shape_and_bad_w1_are_tripwires(self) -> None:
        self.assertGreaterEqual(self.shape.count("r->opt_tripwire = true;"), 4)
        self.assertIn("OPT 0x90280964 request len is not 16", self.shape)
        self.assertIn("OPT w1 is not the reply qid 0x8277096F", self.shape)
        self.assertIn("unmodelled OPT 0x90280964 request shape", self.shape)
        # The fall-through refusal is last and returns REFUSE, not an ack.
        tail = self.shape[self.shape.index(
            "unmodelled OPT 0x90280964 request shape"):]
        self.assertIn("return A6700_CP_ACT_REFUSE;", tail)
        self.assertNotIn("A6700_CP_ACT_ACK", tail)
        # A reply act is never returned after the shape verdict is negative.
        for marker in ("OPT 0x90280964 request len is not 16",
                       "OPT w1 is not the reply qid 0x8277096F"):
            seg = self.shape[self.shape.index(marker):]
            seg = seg[:seg.index("return A6700_CP_ACT_REFUSE;")]
            self.assertNotRegex(seg, r"A6700_CP_ACT_OPT_[AB]|A6700_CP_ACT_ACK")

    def test_constants_match_the_pinned_contract(self) -> None:
        for name, value in (
            ("A6700_CP_OPT_QID", "0x90280964U"),
            ("A6700_CP_OPT_REQ_LEN", "16U"),
            ("A6700_CP_OPT_REPLY_LEN", "12U"),
            ("A6700_CP_OPT_REPLY_QID", "0x8277096FU"),
            ("A6700_CP_OPT_A", "0x00000100U"),
            ("A6700_CP_OPT_B", "0x00000200U"),
            ("A6700_CP_OPT_EMPTY", "0x00000301U"),
            ("A6700_CP_OPT_VALUE", "0U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")


class CpOptReplyBuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.reply = _body(_source(), "static void a6700_cp_opt_build_reply(")

    def test_reply_is_twelve_bytes_and_zeroed(self) -> None:
        self.assertIn("memset(out, 0, A6700_CP_OPT_REPLY_LEN)", self.reply)
        self.assertIn("stw_le_p(out + 0x02, 0)", self.reply)
        self.assertNotRegex(self.reply, r"st[lwq]_le_p\(out \+ 0x00,")

    def test_reply_a_field_widths(self) -> None:
        a = self.reply[:self.reply.index("} else {")]
        self.assertIn("stl_le_p(out + 0x04, 1)", a)
        self.assertIn("stl_le_p(out + 0x08, A6700_CP_OPT_VALUE)", a)
        self.assertNotIn("stb_p", a)

    def test_reply_b_stores_a_byte_at_plus_four(self) -> None:
        # (byte[+0x04] & 0xC1) == 0xC1 is a byte test: a u32 store would zero
        # +0x05..+0x07 (and write 0x000000C1 over the zeroed status area).
        b = self.reply[self.reply.index("} else {"):]
        self.assertIn("stb_p(out + 0x04, 0xC1)", b)
        self.assertNotIn("stl_le_p(out + 0x04", b)
        self.assertNotIn("stl_le_p(out + 0x08", b)
        self.assertNotIn("stw_le_p(out + 0x04", b)


class CpOptReplyPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_reply_reuses_the_single_cp_peer_publisher(self) -> None:
        # One descriptor writer for cmd-4, DMM and OPT, not a second copy.
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)
        self.assertEqual(self.src.count("a6700_cp_peer_put32(s, page, "
                                        "A6700_CP_SLOTS + 4, new_tail)"), 1)
        self.assertIn("act == A6700_CP_ACT_OPT_A || act == A6700_CP_ACT_OPT_B",
                      self.page)

    def test_reply_destination_is_the_request_reply_qid(self) -> None:
        # The descriptor src is the sender's poison; the reply goes to w1.
        self.assertIn("m->dst = r.w[1];", self.page)
        self.assertIn("m->src = A6700_CP_OPT_QID;", self.page)
        self.assertIn("m->len = A6700_CP_OPT_REPLY_LEN;", self.page)
        self.assertIn("a6700_cp_opt_build_reply(m->data, a);", self.page)
        self.assertIn("replied OPT %c", self.page)
        self.assertIn("reply qid 0x%08x", self.page)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-opt TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("else if (r.opt_tripwire) {", self.page)
        self.assertIn("s->opt_trips++", self.page)
        # First trip of each why-class is logged unconditionally.
        self.assertIn("s->opt_why_seen[w] == r.why", self.page)
        self.assertIn("no ack, no reply, request stays", self.page)

    def test_scan_line_and_heartbeat_are_flag_gated(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_OPT_QID && !s->seen_opt", scan)
        self.assertIn("OPT request (dst 0x90280964) queued", scan)
        self.assertIn('s->opt_reply ? "cp-opt-reply=on"', scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->opt_reply) {")
        self.assertLess(guard, tick.index('" opt replies A %u B %u trips %u"'))
        # Flag off leaves the heartbeat line exactly as it was.
        self.assertLess(tick.index("dmm"), guard)


if __name__ == "__main__":
    unittest.main()
