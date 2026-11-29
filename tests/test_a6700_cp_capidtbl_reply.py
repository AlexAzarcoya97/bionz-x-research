"""Source-level checks for the opt-in a6700 ``cp-capidtbl-reply`` property.

The a6700 machine has no C unit-test harness, and QEMU runs are owned by a
later phase, so the property cannot be exercised by booting the model here.
These tests read the machine source instead (the same pattern as
tests/test_a6700_cp_capid_reply.py) and pin the parts a regression would
silently change:

  * the property is registered as a boolean and hard-errors without cp-peer
    and without cp-capid-reply (the token dependency);
  * the default 0x92850750 refusal stays byte-identical when the flag is off;
  * the exact-match rule: src pinned to the FIXED qid 0x8285074F, token ==
    the capid attach token, len 16 with op 2/4, len 4096 with op 1/3,
    block[0] == 0x400, op-1's +0x0c zero - and the two documented omissions
    (the first-boot 0x3ff words at +0x14/+0x18/+0x1c and block[4] at +0x20)
    asserted NOT present as checks;
  * the 24-byte reply layout: zeroed, only +0x04 carries the echoed acked
    word from the request's +0x14;
  * the reply reuses the single cp-peer publisher, which keeps m->dst at the
    request's src;
  * the tripwire branch runs before any ack, and the reply bound trips at
    the 9th reply, not on a second reply.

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


class CpCapidtblReplyPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()

    def test_property_is_a_boolean(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-capidtbl-reply\",\s*"
            r"sony_a6700_get_cp_capidtbl_reply,\s*"
            r"sony_a6700_set_cp_capidtbl_reply\);",
        )
        getter = _body(self.src, "static bool sony_a6700_get_cp_capidtbl_reply(")
        setter = _body(self.src, "static void sony_a6700_set_cp_capidtbl_reply(")
        self.assertIn("s->cp_capidtbl_reply", getter)
        self.assertIn("s->cp_capidtbl_reply = value", setter)

    def test_default_is_off(self) -> None:
        self.assertIn("bool cp_capidtbl_reply;", self.src)
        instance_init = _body(self.src,
                              "static void sony_a6700_instance_init(Object *obj)")
        self.assertNotIn("cp_capidtbl_reply", instance_init)

    def test_requires_cp_peer_with_a_hard_error(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        guard = re.search(
            r"if \(ms->cp_capidtbl_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-capidtbl-reply requires cp-peer=on", init)
        self.assertIsNotNone(guard)
        # The prerequisite is checked before the ring shadow is allocated.
        self.assertLess(guard.start(), init.index("migrate_add_blocker"))

    def test_requires_cp_capid_reply_with_a_hard_error(self) -> None:
        # The exact-match rule pins the token the CAPID attach reply
        # published, so the property is useless (and can never match)
        # without cp-capid-reply=on.
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        guard = re.search(
            r"if \(ms->cp_capidtbl_reply && !ms->cp_capid_reply\) \{\s*"
            r"error_report\(\"cp-capidtbl-reply requires cp-capid-reply=on", init)
        self.assertIsNotNone(guard)
        self.assertIn("cmd 0x1000 attach reply delivers", init)

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        self.assertIn("cp->capidtbl_reply = ms->cp_capidtbl_reply;", init)
        self.assertIn("cp->capidtbl_reply && cp->stage < 3", init)
        note = init[init.index("cp->capidtbl_reply && cp->stage < 3"):]
        note = note[:note.index("\n                }")]
        self.assertIn("CAPIDTBL replies stay disabled", note)


class CpCapidtblReplyClassifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.capidtbl_case = _case(cls.classify, "case A6700_CP_CAPIDTBL_QID:",
                                  "case A6700_CP_ADF_QID:")
        cls.shape = _body(cls.src, "static A6700CpAct a6700_cp_capidtbl_shape(")

    def test_default_refusal_is_unchanged_when_the_flag_is_off(self) -> None:
        # Without the property the destination still falls to today's generic
        # refusal wording, and nothing is tripwired or acked.
        generic = _case(self.classify, "default:",
                        "\n        }\n    }\n    return A6700_CP_ACT_REFUSE;")
        why = 'r->why = "destination not in the allow-list";'
        self.assertIn(why, generic)
        guard = self.capidtbl_case.index("if (!s->capidtbl_reply) {")
        self.assertLess(guard, self.capidtbl_case.index(why))
        # The flag-off branch comes before the stage gate and the shape match.
        self.assertLess(guard, self.capidtbl_case.index("if (s->stage < 3) {"))
        off = self.capidtbl_case[guard:self.capidtbl_case.index("if (s->stage < 3) {")]
        self.assertNotIn("capidtbl_tripwire", off)
        self.assertNotIn("A6700_CP_ACT_", off)

    def test_stage_three_only(self) -> None:
        self.assertIn("if (s->stage < 3) {", self.capidtbl_case)
        self.assertLess(self.capidtbl_case.index("if (s->stage < 3) {"),
                        self.capidtbl_case.index("a6700_cp_capidtbl_shape"))
        self.assertIn("return a6700_cp_capidtbl_shape(s, r);", self.capidtbl_case)

    def test_exact_match_pins_the_fixed_src_qid(self) -> None:
        # 0x8285074F is a FIXED AP-local qid (mov #0x74f + movk #0x8285),
        # unlike capid's dynamic mailbox: the full src is exact-matched.
        self.assertIn("r->src != A6700_CP_CAPIDTBL_SRC_QID", self.shape)
        self.assertIn("#define A6700_CP_CAPIDTBL_SRC_QID   0x8285074FU",
                      self.src)
        # The old transcription error must not survive as a used constant
        # (the contract comment cites it only as the corrected reading).
        self.assertNotIn("0x8285474FU", self.src)
        self.assertNotIn("0x8285474F", self.shape)
        # No base-mask compromise like the capid dynamic-id rule.
        self.assertNotRegex(self.shape, r"r->src\s*&\s*0xFFFF0000U")

    def test_token_is_the_capid_attach_token(self) -> None:
        self.assertIn("ldq_le_p(body + 0x00) != A6700_CP_CAPID_TOKEN", self.shape)
        # A6700_CP_CAPID_TOKEN is 1ULL, so the u64 compare covers the zero
        # high half; no separate 32-bit halves.
        self.assertIn("#define A6700_CP_CAPID_TOKEN      1ULL", self.src)
        self.assertNotIn("ldl_le_p(body + 0x00)", self.shape)

    def test_len_op_pairing(self) -> None:
        self.assertIn("r->len != A6700_CP_CAPIDTBL_REQ_LEN &&", self.shape)
        self.assertIn("r->len != A6700_CP_CAPIDTBL_REQ_LONG", self.shape)
        self.assertIn("#define A6700_CP_CAPIDTBL_REQ_LEN   16U", self.src)
        self.assertIn("#define A6700_CP_CAPIDTBL_REQ_LONG  0x1000U", self.src)
        # The len check precedes the body read: the generic decode validated
        # the payload PA for r->len bytes only.
        self.assertLess(self.shape.index("r->len != A6700_CP_CAPIDTBL_REQ_LEN"),
                         self.shape.index("a6700_cp_read(s->as, r->pa, body"))
        # 16 B body: at most the 16 declared bytes are read.
        self.assertIn("MIN(r->len, sizeof(body))", self.shape)
        # op 2/4 for len 16, op 1/3 for len 4096.
        self.assertIn("op != 2U && op != 4U", self.shape)
        self.assertIn("op != 1U && op != 3U", self.shape)

    def test_op1_additional_checks(self) -> None:
        # block[0] == 0x400 for the 4096-byte forms...
        self.assertIn("ldl_le_p(body + 0x10) != A6700_CP_CAPIDTBL_COUNT",
                      self.shape)
        self.assertIn("#define A6700_CP_CAPIDTBL_COUNT     0x400U", self.src)
        # ...and the op-1 index pair +0x0c..+0x0f is zero (op 3 carries the
        # chunk index pair, so the check is op-1 only).
        self.assertIn("op == 1U && ldl_le_p(body + 0x0c)", self.shape)

    def test_documented_omissions_are_not_checked(self) -> None:
        # The 0x3ff words at +0x14/+0x18/+0x1c are first-boot-only values;
        # +0x14 is the echoed acked word and +0x18/+0x1c must NOT be pinned.
        # (The shape's own comment documents the omission; only a comparison
        # would be a check.)
        self.assertNotRegex(self.shape, r"[=!]=\s*0x3ff")
        self.assertNotIn("0x3ffU", self.shape)
        # block[4] at +0x20 is outside the 32-byte read window.
        self.assertNotIn("body + 0x20", self.shape)
        # The never-written op-1 tail (+0x24..) is not validated either.
        self.assertNotRegex(self.shape, r"body \+ 0x2[4-9]")

    def test_acked_word_is_the_request_plus_0x14_echo(self) -> None:
        # Only the 4096-byte forms carry a +0x14 word; the 16-byte commands
        # echo 0.
        self.assertIn("r->capidtbl_acked = ldl_le_p(body + 0x14);", self.shape)
        self.assertIn("r->capidtbl_acked = 0;", self.shape)

    def test_unknown_shapes_are_named_tripwires(self) -> None:
        self.assertGreaterEqual(self.shape.count("r->capidtbl_tripwire = true;"), 7)
        for why in (
            "CAPIDTBL 0x92850750 request len is not 16 or 4096",
            "CAPIDTBL src is not the fixed qid 0x8285074F",
            "CAPIDTBL token is not the issued capid token",
            "CAPIDTBL op is not 2 or 4 for a 16-byte request",
            "CAPIDTBL +0x0c..+0x0f not zero (16 B command)",
            "CAPIDTBL op is not 1 or 3 for a 4096-byte request",
            "CAPIDTBL block[0] at +0x10 is not 0x400",
            "CAPIDTBL op-1 index pair +0x0c..+0x0f not zero",
        ):
            self.assertIn(why, self.shape)
        # Every tripwire branch refuses and returns no ack and no reply act.
        for m in re.finditer(r"r->capidtbl_tripwire = true;", self.shape):
            tail = self.shape[m.end():]
            refuse = tail.index("return A6700_CP_ACT_REFUSE;")
            branch = tail[:refuse]
            self.assertNotRegex(branch, r"return A6700_CP_ACT_(?!REFUSE)")

    def test_reply_bound_trips_at_the_ninth_reply(self) -> None:
        # The five sites are mutex-serialized, but a boot can legitimately
        # need several replies (op 1, then op-3 chunks, then op 2/4), so the
        # bound is a count, not a single-use guard.
        start = self.shape.index("if (s->capidtbl_replies >= A6700_CP_CAPIDTBL_BOUND)")
        branch = self.shape[start:self.shape.index("return A6700_CP_ACT_CAPIDTBL;",
                                                   start)]
        self.assertIn("r->capidtbl_tripwire = true;", branch)
        self.assertIn("return A6700_CP_ACT_REFUSE;", branch)
        self.assertIn("bounded at 8", branch)
        self.assertIn("#define A6700_CP_CAPIDTBL_BOUND     8U", self.src)
        self.assertNotIn("one reply modelled", self.shape)
        self.assertNotIn("no re-init", self.shape)

    def test_constants_match_the_pinned_contract(self) -> None:
        for name, value in (
            ("A6700_CP_CAPIDTBL_QID", "0x92850750U"),
            ("A6700_CP_CAPIDTBL_SRC_QID", "0x8285074FU"),
            ("A6700_CP_CAPIDTBL_REQ_LEN", "16U"),
            ("A6700_CP_CAPIDTBL_REQ_LONG", "0x1000U"),
            ("A6700_CP_CAPIDTBL_REPLY_LEN", "24U"),
            ("A6700_CP_CAPIDTBL_BODY_RD", "32U"),
            ("A6700_CP_CAPIDTBL_COUNT", "0x400U"),
            ("A6700_CP_CAPIDTBL_BOUND", "8U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")


class CpCapidtblReplyBuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.reply = _body(_source(), "static void a6700_cp_capidtbl_build_reply(")
        cls.src = _source()

    def test_reply_is_twenty_four_bytes_and_zeroed(self) -> None:
        self.assertIn("memset(out, 0, A6700_CP_CAPIDTBL_REPLY_LEN)", self.reply)
        self.assertIn("#define A6700_CP_CAPIDTBL_REPLY_LEN 24U", self.src)

    def test_only_the_acked_word_is_written(self) -> None:
        # The receiver stores +0x04 (block[1]) and +0x14 (the status enum,
        # 0 = "resume table not created") and validates neither; the reply is
        # the zeroed body with exactly one echo store.
        self.assertIn("stl_le_p(out + 0x04, acked);", self.reply)
        self.assertEqual(self.reply.count("stl_le_p(out"), 1)
        self.assertNotIn("stq_le_p", self.reply)
        self.assertNotIn("stb_p", self.reply)
        self.assertNotIn("stw_le_p", self.reply)


class CpCapidtblReplyPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_reply_reuses_the_single_cp_peer_publisher(self) -> None:
        # One descriptor writer for cmd-4, DMM, OPT, CAPID and CAPIDTBL.
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)
        self.assertEqual(self.src.count("a6700_cp_peer_put32(s, page, "
                                        "A6700_CP_SLOTS + 4, new_tail)"), 1)
        self.assertIn("act == A6700_CP_ACT_CAPIDTBL ||", self.page)
        # The existing CAPID need_msg tail stays verbatim (the capid test
        # pins it), so CAPIDTBL joins the chain before the CAPID_0102 line.
        self.assertIn("act == A6700_CP_ACT_CAPID_0102;", self.page)

    def test_reply_destination_is_the_request_src(self) -> None:
        # The CAPIDTBL reply goes to the request's src, the FIXED qid
        # 0x8285074F; the branch must not overwrite m->dst.
        self.assertIn("m->dst = r.src;", self.page)
        start = self.page.index("} else if (act == A6700_CP_ACT_CAPIDTBL) {")
        branch = self.page[start:self.page.index("} else if (act == "
                                                 "A6700_CP_ACT_DMM) {", start)]
        self.assertIn("m->len = A6700_CP_CAPIDTBL_REPLY_LEN;", branch)
        self.assertIn("m->src = A6700_CP_CAPIDTBL_QID;", branch)
        self.assertIn("a6700_cp_capidtbl_build_reply(m->data, r.capidtbl_acked);",
                      branch)
        self.assertNotIn("m->dst =", branch)

    def test_reply_log_line(self) -> None:
        # The log mirrors the CAPID line: op, request len, reply qid, echoed
        # value, reply length.
        self.assertIn("replied CAPIDTBL", self.page)
        self.assertIn("reply qid 0x%08x", self.page)
        self.assertIn("r.capidtbl_op, r.len, r.src", self.page)
        self.assertIn("acked 0x%08x [A]", self.page)
        self.assertIn("A6700_CP_CAPIDTBL_REPLY_LEN, r.capidtbl_acked", self.page)

    def test_capidtbl_is_in_the_message_need_set(self) -> None:
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertIn("act == A6700_CP_ACT_CAPIDTBL", need)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-capidtbl TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("else if (r.capidtbl_tripwire) {", self.page)
        self.assertIn("s->capidtbl_trips++", self.page)
        # First trip of each why-class is logged unconditionally.
        self.assertIn("s->capidtbl_why_seen[w] == r.why", self.page)
        self.assertIn("s->capidtbl_why_n++", self.page)

    def test_scan_line_and_heartbeat_are_flag_gated(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_CAPIDTBL_QID && !s->seen_capidtbl", scan)
        self.assertIn("CAPIDTBL request (dst 0x92850750) queued", scan)
        self.assertIn('s->capidtbl_reply ? "cp-capidtbl-reply=on"', scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->capidtbl_reply) {")
        self.assertLess(guard, tick.index('" capidtbl replies %u trips %u"'))
        # Flag off leaves the heartbeat suffix empty (byte-identical line).
        self.assertIn("capidtbl[0] = '\\0';", tick)
        self.assertLess(tick.index("dmm"), guard)
        self.assertLess(tick.index("opt"), guard)
        self.assertLess(tick.index("capid"), guard)


if __name__ == "__main__":
    unittest.main()
