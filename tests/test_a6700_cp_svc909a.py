"""Source-level checks for the E9303 row 0x909A015A cmd 0x0109 (opt-in cp-adf-svc909a).

Same pattern as tests/test_a6700_cp_svc909c.py: the machine source is read
(no QEMU process, firmware or camera input), the matcher and the reply builder
are transcribed field for field, and the guest-side handling of the sender
FUN_035b41a4 (appFw.so, Ghidra 0x035b41a4) is transcribed as well:

  * request: len 12, w0 0x01092500 (u16 0x2500, u16 cmd 0x0109), w1 0x0001000c,
    raw[8] is the flag (0 or 1), raw[9..11] are zero;
  * reply: 12 bytes; the sender reads only +0x08 (u32 status), mapped by mapper
    B FUN_035abd44 (0 and 1 -> 0).  No echo byte is compared;
  * the consumer FUN_033765c4 treats a stored result of 0 as success;
  * the row is behind cp-adf-svc909a, which requires cp-adf-status-reply=on and
    stage 3; with the property off the destination keeps its prior verdict.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

SVC_QID = 0x909A015A
SVC_REPLY_LEN = 12

# E9303 section 3.1: the observed request body (idx 26, model.log:591).
# raw[8] = 0x00 (flag: *(this+0x1bc) != 0 in the caller in this boot).
SVC_BODY = bytes([0x00, 0x25, 0x09, 0x01, 0x0C, 0x00, 0x01, 0x00,
                  0x00, 0x00, 0x00, 0x00])


def _is_request(raw: bytes, length: int, dst: int = SVC_QID) -> bool:
    """The a6700_cp_svc909a_is_request() predicate, transcribed."""
    if dst != SVC_QID or length != 12 or len(raw) < 12:
        return False
    w0 = int.from_bytes(raw[0:4], "little")
    w1 = int.from_bytes(raw[4:8], "little")
    return (w0 == 0x01092500 and w1 == 0x0001000C and raw[8] <= 1 and
            raw[9] == 0 and raw[10] == 0 and raw[11] == 0)


def _build_reply() -> bytes:
    """a6700_cp_svc909a_build_reply(): zero body, status 0 at +8."""
    out = bytearray(SVC_REPLY_LEN)
    out[0x08:0x0C] = (0).to_bytes(4, "little")
    return bytes(out)


def _mapper_b(status: int) -> int:
    """FUN_035abd44 (mapper B) for the status word, transcribed.

    0 and 1 -> 0; 0xE0000001..0xE0000004 -> 0x88..0x8B; 0xEFFFFFFF -> 0x8C;
    any other nonzero value -> 2.  The signed/unsigned branches are folded
    into the explicit cases; the transcription covers the values the tests use.
    """
    if status == 0xE0000004:
        return 0x8B
    if status == 0xE0000003:
        return 0x8A
    if status == 0xE0000002:
        return 0x89
    if status == 0xE0000001:
        return 0x88
    if status == 0xEFFFFFFF:
        return 0x8C
    if status <= 1:
        return 0
    return 2


def _guest_accepts(reply: bytes) -> bool:
    """The sender FUN_035b41a4 plus its consumer FUN_033765c4, transcribed.

    The sender stores mapper B(reply[+8]); the consumer enters its error
    branch for any nonzero stored word.  The echo at +0x0c is never read.
    """
    status = int.from_bytes(reply[0x08:0x0C], "little")
    return _mapper_b(status) == 0


class SvcRequestMatcherTests(unittest.TestCase):
    def test_live_body_matches(self) -> None:
        self.assertTrue(_is_request(SVC_BODY, 12))

    def test_flag_one_matches_too(self) -> None:
        body = bytearray(SVC_BODY)
        body[8] = 0x01
        self.assertTrue(_is_request(bytes(body), 12))

    def test_raw8_above_one_is_not_a_match(self) -> None:
        body = bytearray(SVC_BODY)
        body[8] = 0x02
        self.assertFalse(_is_request(bytes(body), 12))

    def test_raw9_to_raw11_must_be_zero(self) -> None:
        for index in (9, 10, 11):
            body = bytearray(SVC_BODY)
            body[index] = 0x01
            self.assertFalse(_is_request(bytes(body), 12), index)

    def test_header_words_are_pinned(self) -> None:
        # 0x2500 and 0x0109 (cmd) and 0x000c and 0x0001 are exact.
        for index, value in ((0, 0x01), (1, 0x26), (2, 0x0A), (4, 0x0D),
                             (6, 0x02)):
            body = bytearray(SVC_BODY)
            body[index] = value
            self.assertFalse(_is_request(bytes(body), 12), index)

    def test_the_cmd_0x0101_and_0x0102_rows_do_not_match(self) -> None:
        # Same service, other cmds: the 0x0102 seq row and the 0x0101 row.
        for cmd in (0x0101, 0x0102, 0x010A):
            body = bytearray(SVC_BODY)
            body[2] = cmd & 0xFF
            body[3] = cmd >> 8
            self.assertFalse(_is_request(bytes(body), 12), hex(cmd))

    def test_wrong_length_destination_or_short_raw_never_match(self) -> None:
        self.assertFalse(_is_request(SVC_BODY, 40))
        self.assertFalse(_is_request(SVC_BODY, 10))
        self.assertFalse(_is_request(SVC_BODY, 12, dst=0x909C015B))
        self.assertFalse(_is_request(SVC_BODY[:11], 12))


class SvcReplyTests(unittest.TestCase):
    def test_reply_is_twelve_bytes_with_status_zero_only(self) -> None:
        reply = _build_reply()
        self.assertEqual(len(reply), SVC_REPLY_LEN)
        self.assertEqual(int.from_bytes(reply[8:12], "little"), 0)
        self.assertEqual(reply[:8], bytes(8))

    def test_guest_accepts_the_status_zero_reply(self) -> None:
        self.assertTrue(_guest_accepts(_build_reply()))

    def test_guest_accepts_status_one(self) -> None:
        reply = bytearray(_build_reply())
        reply[8] = 0x01
        self.assertTrue(_guest_accepts(bytes(reply)))

    def test_bytes_outside_the_status_word_are_not_read(self) -> None:
        # The reply is 12 bytes (outlen 0xc): only +0x08..+0x0b is read.
        reply = bytearray(_build_reply())
        reply[0] = 0xAA
        reply[4] = 0x55
        self.assertTrue(_guest_accepts(bytes(reply)))

    def test_guest_refuses_the_mapped_error_statuses(self) -> None:
        for status in (0xE0000001, 0xE0000002, 0xE0000003, 0xE0000004,
                       0xEFFFFFFF, 0x2):
            reply = bytearray(_build_reply())
            reply[8:12] = status.to_bytes(4, "little")
            self.assertFalse(_guest_accepts(bytes(reply)), hex(status))


class SvcSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.matcher = _body(cls.src, "static bool a6700_cp_svc909a_is_request(")
        cls.builder = _body(cls.src,
                            "static void a6700_cp_svc909a_build_reply(")
        # The new block sits at the top of the shared 0x909A015A / 0x92840747
        # case, before the cp-seq shape dispatch.
        cls.shared = _case(cls.classify, "case A6700_CP_SEQ_HDMI_QID:",
                           "        default:")

    def test_constants_and_act(self) -> None:
        self.assertRegex(self.src, r"#define A6700_CP_SVC909A_QID\s+0x909A015AU")
        self.assertRegex(self.src, r"#define A6700_CP_SVC909A_LEN\s+12U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC909A_REPLY_LEN\s+12U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC909A_BOUND\s+8U")
        self.assertIn("A6700_CP_ACT_SVC909A,", self.src)

    def test_matcher_clauses_are_exact(self) -> None:
        for check in ("r->len == A6700_CP_SVC909A_LEN",
                      "r->w[0] == 0x01092500U",
                      "r->w[1] == 0x0001000CU",
                      "r->raw[8] <= 1U",
                      "r->raw[9] == 0x00U && r->raw[10] == 0x00U && "
                      "r->raw[11] == 0x00U"):
            self.assertIn(check, self.matcher, check)

    def test_reply_builder_writes_status_only(self) -> None:
        self.assertIn("stl_le_p(out + 0x08, 0);", self.builder)
        self.assertIn("memset(out, 0, A6700_CP_SVC909A_REPLY_LEN);", self.builder)
        self.assertNotIn("out[0x0c]", self.builder)

    def test_new_block_is_gated_and_precedes_the_seq_shape(self) -> None:
        gate = ("if (r->dst == A6700_CP_SEQ_HDMI_QID && s->adf_svc909a &&\n"
                "                s->adf_status_reply && s->stage >= 3 &&\n"
                "                a6700_cp_svc909a_is_request(r)) {")
        self.assertIn(gate, self.shared)
        self.assertLess(self.shared.index(gate),
                        self.shared.index("return A6700_CP_ACT_SVC909A;"))
        self.assertLess(self.shared.index("return A6700_CP_ACT_SVC909A;"),
                        self.shared.index("if (s->seq_reply && s->stage >= 3)"))

    def test_bound_and_src_refusals_are_named(self) -> None:
        self.assertIn("if (r->src == 0) {", self.shared)
        self.assertIn("if (s->svc909a_acks >= A6700_CP_SVC909A_BOUND) {",
                      self.shared)
        self.assertIn("0x909A015A cmd 0x0109: bounded at 8 replies", self.shared)

    def test_publisher_and_need_msg(self) -> None:
        self.assertIn("act == A6700_CP_ACT_SVC909A ||", self.src)
        self.assertIn("act == A6700_CP_ACT_SVC909A) {\n                m->len = "
                      "A6700_CP_SVC909A_REPLY_LEN;", self.src)
        self.assertIn("m->src = A6700_CP_SVC909A_QID;", self.src)
        self.assertIn("a6700_cp_svc909a_build_reply(m->data);", self.src)

    def test_property_is_registered_default_off_and_requires_status_reply(self) -> None:
        self.assertRegex(
            self.src,
            r'object_class_property_add_bool\(oc, "cp-adf-svc909a",\s*'
            r"sony_a6700_get_cp_adf_svc909a,\s*sony_a6700_set_cp_adf_svc909a\);")
        self.assertIn('object_class_property_set_description(oc, "cp-adf-svc909a"',
                      self.src)
        self.assertIn("bool cp_adf_svc909a;", self.src)
        self.assertIn("bool adf_svc909a;", self.src)
        self.assertIn("cp->adf_svc909a = ms->cp_adf_svc909a;", self.src)
        self.assertIn("if (ms->cp_adf_svc909a && !ms->cp_adf_status_reply) {",
                      self.src)

    def test_counters_exist_and_log_the_ack_and_reply(self) -> None:
        self.assertIn("unsigned svc909a_acks;", self.src)
        self.assertIn("unsigned svc909a_replies;", self.src)
        self.assertIn("s->svc909a_acks++;", self.src)
        self.assertIn("s->svc909a_replies++;", self.src)
        self.assertIn("replied svc 0x909A015A cmd 0x0109", self.src)


if __name__ == "__main__":
    unittest.main()
