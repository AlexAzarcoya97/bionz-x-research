"""Source-level checks for the E9302 row 0x909C015B cmd 0x0101 (opt-in cp-adf-svc909c).

Same pattern as tests/test_a6700_cp_adf_st567.py: the machine source is read
(no QEMU process, firmware or camera input), the matcher and the reply builder
are transcribed field for field, and the guest-side compare of the sender
FUN_035b7194 (appFw.so, Ghidra 0x035b7194) is transcribed as well:

  * request: len 12, w0 0x01010000 (u16 0x0000, u16 cmd 0x0101), w1 0x0001000c,
    raw[8] is the flag (0 or 1), raw[9..11] are zero;
  * reply: 16 bytes; the guest reads only +0x08 (u32 status, 0 = success) and
    +0x0c (u8 echo, must equal the request flag);
  * the row is behind cp-adf-svc909c, which requires cp-adf-status-reply=on and
    stage 3; with the property off the destination keeps the generic refusal.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

SVC_QID = 0x909C015B
SVC_REPLY_LEN = 16

# E9298 section 9 / E9302 section 3.1: the observed request body (idx 25).
# raw[8] = 0x01 (flag: *(this+0x1bc) == 0 in the caller).
SVC_BODY = bytes([0x00, 0x00, 0x01, 0x01, 0x0C, 0x00, 0x01, 0x00,
                  0x01, 0x00, 0x00, 0x00])


def _is_request(raw: bytes, length: int, dst: int = SVC_QID) -> bool:
    """The a6700_cp_svc909c_is_request() predicate, transcribed."""
    if dst != SVC_QID or length != 12 or len(raw) < 12:
        return False
    w0 = int.from_bytes(raw[0:4], "little")
    w1 = int.from_bytes(raw[4:8], "little")
    return (w0 == 0x01010000 and w1 == 0x0001000C and raw[8] <= 1 and
            raw[9] == 0 and raw[10] == 0 and raw[11] == 0)


def _build_reply(flag: int) -> bytes:
    """a6700_cp_svc909c_build_reply(): zero body, status 0 at +8, echo at +0x0c."""
    out = bytearray(SVC_REPLY_LEN)
    out[0x08:0x0C] = (0).to_bytes(4, "little")
    out[0x0C] = flag
    return bytes(out)


def _guest_accepts(reply: bytes, request: bytes) -> bool:
    """The caller's compare in FUN_035b7194, transcribed.

    Status word at +0x08 nonzero goes to mapper D (never 0); status 0 then
    requires the signed echo byte at +0x0c to equal the signed request flag
    at request[8].  Success stores 0 (csel eq -> wzr), anything else 0x90.
    """
    status = int.from_bytes(reply[0x08:0x0C], "little")
    if status != 0:
        return False
    echo = reply[0x0C] - 256 if reply[0x0C] >= 128 else reply[0x0C]
    flag = request[8] - 256 if request[8] >= 128 else request[8]
    return echo == flag


class SvcRequestMatcherTests(unittest.TestCase):
    def test_live_body_matches(self) -> None:
        self.assertTrue(_is_request(SVC_BODY, 12))

    def test_flag_zero_matches_too(self) -> None:
        body = bytearray(SVC_BODY)
        body[8] = 0x00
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
        for index, value in ((0, 0x01), (2, 0x02), (4, 0x01), (6, 0x02)):
            body = bytearray(SVC_BODY)
            body[index] = value
            self.assertFalse(_is_request(bytes(body), 12), index)

    def test_wrong_length_destination_or_short_raw_never_match(self) -> None:
        self.assertFalse(_is_request(SVC_BODY, 40))
        self.assertFalse(_is_request(SVC_BODY, 10))
        self.assertFalse(_is_request(SVC_BODY, 12, dst=0x909A015A))
        self.assertFalse(_is_request(SVC_BODY[:11], 12))


class SvcReplyTests(unittest.TestCase):
    def test_reply_is_sixteen_bytes_with_status_zero_and_echo(self) -> None:
        reply = _build_reply(0x01)
        self.assertEqual(len(reply), SVC_REPLY_LEN)
        self.assertEqual(int.from_bytes(reply[8:12], "little"), 0)
        self.assertEqual(reply[0x0C], 0x01)
        self.assertEqual(reply[:8], bytes(8))
        self.assertEqual(reply[0x0D:], bytes(3))

    def test_guest_accepts_the_reply_for_flag_one_and_zero(self) -> None:
        self.assertTrue(_guest_accepts(_build_reply(0x01), SVC_BODY))
        zero = bytearray(SVC_BODY)
        zero[8] = 0x00
        self.assertTrue(_guest_accepts(_build_reply(0x00), bytes(zero)))

    def test_guest_refuses_a_reply_whose_echo_differs(self) -> None:
        self.assertFalse(_guest_accepts(_build_reply(0x00), SVC_BODY))
        zero = bytearray(SVC_BODY)
        zero[8] = 0x00
        self.assertFalse(_guest_accepts(_build_reply(0x01), bytes(zero)))

    def test_guest_refuses_a_nonzero_status(self) -> None:
        reply = bytearray(_build_reply(0x01))
        reply[8] = 0x01
        self.assertFalse(_guest_accepts(bytes(reply), SVC_BODY))
        reply = bytearray(_build_reply(0x01))
        reply[8:12] = (0xE0000001).to_bytes(4, "little")
        self.assertFalse(_guest_accepts(bytes(reply), SVC_BODY))


class SvcSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_SVC909C_QID:",
                         "        default:")
        cls.matcher = _body(cls.src, "static bool a6700_cp_svc909c_is_request(")
        cls.builder = _body(cls.src,
                            "static void a6700_cp_svc909c_build_reply(")

    def test_constants_and_act(self) -> None:
        self.assertRegex(self.src, r"#define A6700_CP_SVC909C_QID\s+0x909C015BU")
        self.assertRegex(self.src, r"#define A6700_CP_SVC909C_LEN\s+12U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC909C_REPLY_LEN\s+16U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC909C_BOUND\s+8U")
        self.assertIn("A6700_CP_ACT_SVC909C,", self.src)

    def test_matcher_clauses_are_exact(self) -> None:
        for check in ("r->len == A6700_CP_SVC909C_LEN",
                      "r->w[0] == 0x01010000U",
                      "r->w[1] == 0x0001000CU",
                      "r->raw[8] <= 1U",
                      "r->raw[9] == 0x00U && r->raw[10] == 0x00U && "
                      "r->raw[11] == 0x00U"):
            self.assertIn(check, self.matcher, check)

    def test_reply_builder_writes_status_and_echo_only(self) -> None:
        self.assertIn("stl_le_p(out + 0x08, 0);", self.builder)
        self.assertIn("out[0x0c] = flag;", self.builder)
        self.assertIn("memset(out, 0, A6700_CP_SVC909C_REPLY_LEN);", self.builder)

    def test_case_is_gated_by_its_flag_status_reply_and_stage(self) -> None:
        self.assertIn("if (!s->adf_svc909c || !s->adf_status_reply || "
                      "s->stage < 3) {", self.case)
        self.assertLess(self.case.index("if (!s->adf_svc909c"),
                        self.case.index("return A6700_CP_ACT_SVC909C;"))
        # The disabled path keeps the generic refusal text of the default branch.
        disabled = self.case[self.case.index("if (!s->adf_svc909c"):]
        disabled = disabled[:disabled.index("}")]
        self.assertIn('r->why = "destination not in the allow-list";', disabled)
        self.assertIn("if (!a6700_cp_svc909c_is_request(r)) {", self.case)
        self.assertIn("if (r->src == 0) {", self.case)
        self.assertIn("if (s->svc909c_acks >= A6700_CP_SVC909C_BOUND) {",
                      self.case)

    def test_destination_is_only_in_the_new_case(self) -> None:
        # The 0x909C015B destination must not appear in any other branch.
        self.assertEqual(self.classify.count("A6700_CP_SVC909C_QID"), 1)

    def test_publisher_and_need_msg(self) -> None:
        self.assertIn("act == A6700_CP_ACT_SVC909C ||", self.src)
        self.assertIn("act == A6700_CP_ACT_SVC909C) {\n                m->len = "
                      "A6700_CP_SVC909C_REPLY_LEN;", self.src)
        self.assertIn("m->src = A6700_CP_SVC909C_QID;", self.src)
        self.assertIn("a6700_cp_svc909c_build_reply(m->data, r.raw[8]);", self.src)

    def test_property_is_registered_default_off_and_requires_status_reply(self) -> None:
        self.assertRegex(
            self.src,
            r'object_class_property_add_bool\(oc, "cp-adf-svc909c",\s*'
            r"sony_a6700_get_cp_adf_svc909c,\s*sony_a6700_set_cp_adf_svc909c\);")
        self.assertIn('object_class_property_set_description(oc, "cp-adf-svc909c"',
                      self.src)
        self.assertIn("bool cp_adf_svc909c;", self.src)
        self.assertIn("bool adf_svc909c;", self.src)
        self.assertIn("cp->adf_svc909c = ms->cp_adf_svc909c;", self.src)
        self.assertIn("if (ms->cp_adf_svc909c && !ms->cp_adf_status_reply) {",
                      self.src)

    def test_counters_exist_and_log_the_ack_and_reply(self) -> None:
        self.assertIn("unsigned svc909c_acks;", self.src)
        self.assertIn("unsigned svc909c_replies;", self.src)
        self.assertIn("s->svc909c_acks++;", self.src)
        self.assertIn("s->svc909c_replies++;", self.src)
        self.assertIn("replied svc 0x909C015B cmd 0x0101", self.src)


if __name__ == "__main__":
    unittest.main()
