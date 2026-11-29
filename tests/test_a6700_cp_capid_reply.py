"""Source-level checks for the opt-in a6700 ``cp-capid-reply`` machine property.

The a6700 machine has no C unit-test harness, and QEMU runs are owned by a
later phase, so the property cannot be exercised by booting the model here.
These tests read the machine source instead (the same pattern as
tests/test_a6700_cp_opt_reply.py) and pin the parts a regression would
silently change:

  * the property is registered as a boolean and hard-errors without cp-peer;
  * the default 0x9004015E refusal stays byte-identical when the flag is off;
  * the exact 24-byte request match (w0, w2..w5, src base 0x8030) and the
    fact that only the src *base* is stable, never the full one-shot id;
  * the command dispatch: 0x1000 carries the non-zero [A] token,
    0x1001/0x1002 carry a zero token (the sender forces *out = 0),
    0x1003/0x1005 are ack-only, anything else is a tripwire;
  * the 16-byte reply layout (u32 1 at +0x00, cmd echo at +0x04, u64 token
    at +0x08);
  * the reply reuses the single cp-peer publisher, which keeps m->dst at the
    request's src (the one-shot mailbox);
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


class CpCapidReplyPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()

    def test_property_is_a_boolean(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-capid-reply\",\s*"
            r"sony_a6700_get_cp_capid_reply,\s*sony_a6700_set_cp_capid_reply\);",
        )
        getter = _body(self.src, "static bool sony_a6700_get_cp_capid_reply(")
        setter = _body(self.src, "static void sony_a6700_set_cp_capid_reply(")
        self.assertIn("s->cp_capid_reply", getter)
        self.assertIn("s->cp_capid_reply = value", setter)

    def test_default_is_off(self) -> None:
        # The machine state field starts false (g_new0 of the machine object
        # and no instance_init assignment), and the stub copy is only taken
        # from the property.
        self.assertIn("bool cp_capid_reply;", self.src)
        instance_init = _body(self.src,
                              "static void sony_a6700_instance_init(Object *obj)")
        self.assertNotIn("cp_capid_reply", instance_init)

    def test_requires_cp_peer_with_a_hard_error(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        guard = re.search(
            r"if \(ms->cp_capid_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-capid-reply requires cp-peer=on", init)
        self.assertIsNotNone(guard)
        # The prerequisite is checked before the ring shadow is allocated.
        self.assertLess(guard.start(), init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        self.assertIn("cp->capid_reply = ms->cp_capid_reply;", init)
        self.assertIn("cp->capid_reply && cp->stage < 3", init)
        note = init[init.index("cp->capid_reply && cp->stage < 3"):]
        note = note[:note.index("\n                }")]
        self.assertIn("CAPID replies stay disabled", note)


class CpCapidReplyClassifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.capid_case = _case(cls.classify, "case A6700_CP_CAPID_QID:",
                               "case A6700_CP_ADF_QID:")
        cls.shape = _body(cls.src, "static A6700CpAct a6700_cp_capid_shape(")

    def test_default_refusal_is_unchanged_when_the_flag_is_off(self) -> None:
        # Without the property the destination still falls to today's generic
        # refusal wording, and nothing is tripwired or acked.
        generic = _case(self.classify, "default:",
                        "\n        }\n    }\n    return A6700_CP_ACT_REFUSE;")
        why = "r->why = \"destination not in the allow-list\";"
        self.assertIn(why, generic)
        guard = self.capid_case.index("if (!s->capid_reply) {")
        self.assertLess(guard, self.capid_case.index(why))
        # The flag-off branch comes before the stage gate and the shape match.
        self.assertLess(guard, self.capid_case.index("if (s->stage < 3) {"))
        off = self.capid_case[guard:self.capid_case.index("if (s->stage < 3) {")]
        self.assertNotIn("capid_tripwire", off)
        self.assertNotIn("A6700_CP_ACT_", off)

    def test_stage_three_only(self) -> None:
        self.assertIn("if (s->stage < 3) {", self.capid_case)
        self.assertLess(self.capid_case.index("if (s->stage < 3) {"),
                        self.capid_case.index("a6700_cp_capid_shape"))
        self.assertIn("return a6700_cp_capid_shape(s, r);", self.capid_case)

    def test_exact_match_is_len_zero_words_and_src_base(self) -> None:
        self.assertIn("r->len != A6700_CP_CAPID_REQ_LEN", self.shape)
        # All 24 bytes are re-read from AP DRAM: the generic decode only keeps
        # w[0..3] over 16 bytes, so w[4]/w[5] do not exist in A6700CpReq.
        self.assertIn("uint8_t body[A6700_CP_CAPID_REQ_LEN];", self.shape)
        self.assertIn("a6700_cp_read(s->as, r->pa, body, sizeof(body));",
                      self.shape)
        for off in ("0x00", "0x08", "0x0c", "0x10", "0x14"):
            self.assertIn("ldl_le_p(body + %s)" % off, self.shape)
        # w0 protected through the body read, and r->w is never indexed past 3
        # (that would read past the end of the four-word array).
        self.assertIn("ldl_le_p(body + 0x00)", self.shape)
        self.assertNotRegex(self.shape, r"r->w\[[4-9]\]")

    def test_src_base_not_full_src_is_required(self) -> None:
        # The low half is a per-call bitmap index; only 0x8030 is stable.
        self.assertIn("(r->src & 0xFFFF0000U) != A6700_CP_CAPID_SRC_BASE",
                      self.shape)
        self.assertIn("#define A6700_CP_CAPID_SRC_BASE   0x80300000U", self.src)
        # A full-src equality against the observed 0x803061CC would freeze a
        # single bitmap index and is explicitly not wanted.
        self.assertNotIn("0x803061CC", self.shape)
        self.assertNotRegex(self.shape, r"r->src\s*==\s*0x8030")

    def test_command_dispatch(self) -> None:
        self.assertIn("case A6700_CP_CAPID_ATTACH:", self.shape)
        self.assertIn("case A6700_CP_CAPID_0101:", self.shape)
        self.assertIn("case A6700_CP_CAPID_0102:", self.shape)
        self.assertIn("case A6700_CP_CAPID_0103:", self.shape)
        self.assertIn("case A6700_CP_CAPID_0105:", self.shape)
        self.assertIn("return A6700_CP_ACT_CAPID_1000;", self.shape)
        self.assertIn("return A6700_CP_ACT_CAPID_0102;", self.shape)
        # 0x1003/0x1005 are genuinely fire-and-forget: ack only, no message.
        ack = self.shape[self.shape.index("case A6700_CP_CAPID_0103:"):]
        ack = ack[:ack.index("default:")]
        self.assertIn("return A6700_CP_ACT_ACK;", ack)
        self.assertNotIn("A6700_CP_ACT_CAPID_", ack)
        # 0x1001/0x1002 are matched before the ack-only commands.
        self.assertLess(self.shape.index("return A6700_CP_ACT_CAPID_0102;"),
                        self.shape.index("case A6700_CP_CAPID_0103:"))

    def test_attach_beyond_the_bound_is_refused(self) -> None:
        start = self.shape.index("if (s->capid_replies >= 4) {")
        branch = self.shape[start:self.shape.index(
            "return A6700_CP_ACT_CAPID_1000;", start)]
        self.assertIn("r->capid_tripwire = true;", branch)
        self.assertIn("return A6700_CP_ACT_REFUSE;", branch)
        self.assertIn("attach #5: bounded at 4", branch)
        # Repeated attaches below the bound are decoded-safe (the token
        # consumer is idempotent), so no single-reply guard may remain.
        self.assertNotIn("one token modelled", self.shape)
        self.assertNotIn("no re-init", self.shape)

    def test_unknown_command_is_a_tripwire(self) -> None:
        self.assertGreaterEqual(self.shape.count("r->capid_tripwire = true;"), 4)
        self.assertIn("CAPID 0x9004015E request len is not 24", self.shape)
        self.assertIn("CAPID body is not {0,cmd,0,0,0,0} (24 B)", self.shape)
        self.assertIn("CAPID src base is not the 0x8030 reply mailbox",
                      self.shape)
        self.assertIn("unknown CAPID 0x9004015E cmd", self.shape)
        # The default branch refuses and returns no ack and no reply act.
        tail = self.shape[self.shape.index("default:"):]
        tail = tail[:tail.index("\n    }\n    r->capid_cmd = cmd;")]
        self.assertIn("return A6700_CP_ACT_REFUSE;", tail)
        self.assertNotIn("A6700_CP_ACT_ACK", tail)
        self.assertNotIn("A6700_CP_ACT_CAPID_", tail)
        self.assertNotRegex(tail, r"return A6700_CP_ACT_(?!REFUSE)")

    def test_constants_match_the_pinned_contract(self) -> None:
        for name, value in (
            ("A6700_CP_CAPID_QID", "0x9004015EU"),
            ("A6700_CP_CAPID_REQ_LEN", "24U"),
            ("A6700_CP_CAPID_REPLY_LEN", "16U"),
            ("A6700_CP_CAPID_SRC_BASE", "0x80300000U"),
            ("A6700_CP_CAPID_ATTACH", "0x1000U"),
            ("A6700_CP_CAPID_0101", "0x1001U"),
            ("A6700_CP_CAPID_0102", "0x1002U"),
            ("A6700_CP_CAPID_0103", "0x1003U"),
            ("A6700_CP_CAPID_0105", "0x1005U"),
            ("A6700_CP_CAPID_TOKEN", "1ULL"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")
        # The token is an explicit [A] choice, non-zero, never a decoded value.
        token = re.search(r"#define A6700_CP_CAPID_TOKEN\s+(\S+)", self.src)
        self.assertNotEqual(token.group(1), "0ULL")
        self.assertIn("[A]", self.src[self.src.index("#define A6700_CP_CAPID_QID")
                                     - 2000:])
        self.assertIn("not a decoded CP", self.src)


class CpCapidReplyBuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.reply = _body(_source(), "static void a6700_cp_capid_build_reply(")

    def test_reply_is_sixteen_bytes_and_zeroed(self) -> None:
        self.assertIn("memset(out, 0, A6700_CP_CAPID_REPLY_LEN)", self.reply)
        self.assertIn("#define A6700_CP_CAPID_REPLY_LEN  16U", _source())

    def test_reply_header_fields(self) -> None:
        self.assertIn("stl_le_p(out + 0x00, 1);", self.reply)
        self.assertIn("stl_le_p(out + 0x04, cmd);", self.reply)
        # u32 at +0x00/+0x04, not wider or narrower stores.
        self.assertNotIn("stb_p(out + 0x00", self.reply)
        self.assertNotIn("stq_le_p(out + 0x00", self.reply)
        self.assertNotIn("stq_le_p(out + 0x04", self.reply)
        self.assertNotIn("stb_p(out + 0x04", self.reply)

    def test_token_is_nonzero_only_for_the_attach(self) -> None:
        self.assertIn("if (cmd == A6700_CP_CAPID_ATTACH) {", self.reply)
        self.assertIn("stq_le_p(out + 0x08, A6700_CP_CAPID_TOKEN);", self.reply)
        # The zero token for 0x1001/0x1002 comes from the memset: no
        # unconditional token store that would overwrite it.
        self.assertEqual(self.reply.count("stq_le_p(out + 0x08"), 1)
        self.assertIn("str xzr,[x25]", _source())  # the decoded receiver proof


class CpCapidReplyPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_reply_reuses_the_single_cp_peer_publisher(self) -> None:
        # One descriptor writer for cmd-4, DMM, OPT and CAPID, not a copy.
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)
        self.assertEqual(self.src.count("a6700_cp_peer_put32(s, page, "
                                        "A6700_CP_SLOTS + 4, new_tail)"), 1)
        self.assertIn("act == A6700_CP_ACT_CAPID_1000 ||", self.page)
        self.assertIn("act == A6700_CP_ACT_CAPID_0102;", self.page)

    def test_reply_destination_is_the_request_src_mailbox(self) -> None:
        # The CAPID reply goes to the request's src (the per-call dynamic id);
        # the branch must not overwrite m->dst like the OPT reply does.
        self.assertIn("m->dst = r.src;", self.page)
        start = self.page.index("} else if (act == A6700_CP_ACT_CAPID_1000 ||")
        branch = self.page[start:self.page.index("} else if (act == "
                                                 "A6700_CP_ACT_DMM) {", start)]
        self.assertIn("m->len = A6700_CP_CAPID_REPLY_LEN;", branch)
        self.assertIn("m->src = A6700_CP_CAPID_QID;", branch)
        self.assertIn("a6700_cp_capid_build_reply(m->data, r.capid_cmd);",
                      branch)
        self.assertNotIn("m->dst =", branch)
        self.assertIn("replied CAPID", self.page)
        self.assertIn("reply qid 0x%08x", self.page)

    def test_capid_is_in_the_message_need_set(self) -> None:
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertIn("act == A6700_CP_ACT_CAPID_1000", need)
        self.assertIn("act == A6700_CP_ACT_CAPID_0102", need)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-capid TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("else if (r.capid_tripwire) {", self.page)
        self.assertIn("s->capid_trips++", self.page)
        # First trip of each why-class is logged unconditionally.
        self.assertIn("s->capid_why_seen[w] == r.why", self.page)
        self.assertIn("no ack, no reply, request stays", self.page)

    def test_scan_line_and_heartbeat_are_flag_gated(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_CAPID_QID && !s->seen_capid", scan)
        self.assertIn("CAPID request (dst 0x9004015E) queued", scan)
        self.assertIn('s->capid_reply ? "cp-capid-reply=on"', scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->capid_reply) {")
        self.assertLess(guard,
                        tick.index('" capid replies %u trips %u"'))
        # Flag off leaves the heartbeat line exactly as it was.
        self.assertLess(tick.index("dmm"), guard)
        self.assertLess(tick.index("opt"), guard)


if __name__ == "__main__":
    unittest.main()
