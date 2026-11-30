"""Source-level checks for the E9304 row 0x92840747 cmd 0x0161 (opt-in cp-adf-svc9284).

Same pattern as tests/test_a6700_cp_svc909a.py: the machine source is read
(no QEMU process, firmware or camera input), the matcher and the reply builder
are transcribed field for field, and the guest-side handling of the sender
FUN_035b1704 (appFw.so, Ghidra 0x035b1704; ELF 0x34b1704) is transcribed too:

  * request: len 10, w0 0x0161200d (u16 0x200d, u16 cmd 0x0161), w1 0x8001000a,
    raw[8] is the mode byte (the sender writes only 0..4), raw[9] is zero;
  * the mode byte comes from a 5-entry jump table on the consumer's
    *(this+0x1bc): 0 -> 1, 1 -> 2, 2 -> 4, 3 -> 3, 4 -> not written (0); a
    value above 4 logs an error and is sent with mode 0;
  * reply: 12 bytes; the sender reads only +0x08 (u32 status), mapped by
    mapper A FUN_035aada8 (0 -> 0).  No echo byte is compared;
  * the consumer FUN_03557d94 treats a stored result of 0 as success and then
    calls FUN_03594ac4 -> FUN_035b1858, which is `str wzr,[x1]` only (no second
    CP request);
  * the row is behind cp-adf-svc9284, which requires cp-adf-status-reply=on and
    stage 3; with the property off the destination keeps its prior verdict.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

ADF_QID = 0x92840747
SVC_REPLY_LEN = 12

# E9303 section 4 / E9304: the observed request body (idx 29, model.log:603),
# payload 0d 20 61 01 0a 00 01 80 00 00.  raw[8] = 0x00: the mode byte is 0,
# which the sender writes for input 4 or for an out-of-range input.
SVC_BODY = bytes([0x0D, 0x20, 0x61, 0x01, 0x0A, 0x00, 0x01, 0x80, 0x00, 0x00])

# Mode bytes the sender can write (jump table, E9304 section 3.1).
MODE_TABLE = {0: 1, 1: 2, 2: 4, 3: 3, 4: 0}


def _is_request(raw: bytes, length: int, dst: int = ADF_QID) -> bool:
    """The a6700_cp_svc9284_is_request() predicate, transcribed (with the dst check the caller makes)."""
    if dst != ADF_QID or length != 10 or len(raw) < 10:
        return False
    w0 = int.from_bytes(raw[0:4], "little")
    w1 = int.from_bytes(raw[4:8], "little")
    return (w0 == 0x0161200D and w1 == 0x8001000A and raw[8] <= 4 and
            raw[9] == 0)


def _build_reply() -> bytes:
    """a6700_cp_svc9284_build_reply(): zero body, status 0 at +8."""
    out = bytearray(SVC_REPLY_LEN)
    out[0x08:0x0C] = (0).to_bytes(4, "little")
    return bytes(out)


def _mapper_a(status: int) -> int:
    """FUN_035aada8 (mapper A), transcribed for the values the tests use.

    0 -> 0 (`cbz w0` at 0x35aadf0 and the 0x580000 / 0x590010 cases fall to the
    same 0); 1 -> 0x69; 2 -> 0x6a; every value not listed here is treated as an
    error by these tests (only the success case matters to the guest path).
    """
    if status == 0:
        return 0
    if status == 1:
        return 0x69
    if status == 2:
        return 0x6A
    return 2


def _mode_byte(input_value: int) -> int:
    """The request mode byte the sender writes for a consumer value (E9304 3.1)."""
    if input_value > 4:
        return 0           # out-of-range: error log, mode stays 0
    return MODE_TABLE[input_value]


def _guest_accepts(reply: bytes) -> bool:
    """The sender FUN_035b1704 plus its consumer FUN_03557d94, transcribed.

    The sender stores mapper A(reply[+8]); the consumer treats a stored 0 as
    success and makes no further CP request (FUN_035b1858 is a stub).
    """
    status = int.from_bytes(reply[0x08:0x0C], "little")
    return _mapper_a(status) == 0


class SvcRequestMatcherTests(unittest.TestCase):
    def test_live_body_matches(self) -> None:
        self.assertTrue(_is_request(SVC_BODY, 10))

    def test_every_mode_byte_the_sender_can_write_matches(self) -> None:
        for mode in (0, 1, 2, 3, 4):
            body = bytearray(SVC_BODY)
            body[8] = mode
            self.assertTrue(_is_request(bytes(body), 10), mode)

    def test_mode_above_four_is_not_a_match(self) -> None:
        for mode in (5, 0x7F, 0x80, 0xFF):
            body = bytearray(SVC_BODY)
            body[8] = mode
            self.assertFalse(_is_request(bytes(body), 10), mode)

    def test_mode_byte_range_is_exactly_the_sender_set(self) -> None:
        # The matcher accepts raw[8] <= 4; the sender can write exactly the
        # values of MODE_TABLE (0 and the four table values).
        self.assertEqual(sorted(set(MODE_TABLE.values())), [0, 1, 2, 3, 4])
        for input_value in range(0, 8):
            self.assertTrue(_is_request(
                bytes(SVC_BODY[:8]) + bytes([_mode_byte(input_value), 0]), 10),
                input_value)

    def test_raw9_must_be_zero(self) -> None:
        body = bytearray(SVC_BODY)
        body[9] = 0x01
        self.assertFalse(_is_request(bytes(body), 10))

    def test_header_words_are_pinned(self) -> None:
        # 0x200d, cmd 0x0161, len 0x000a, 0x8001 are exact.
        for index, value in ((0, 0x0E), (1, 0x21), (2, 0x62), (3, 0x02),
                             (4, 0x0B), (6, 0x02), (7, 0x81)):
            body = bytearray(SVC_BODY)
            body[index] = value
            self.assertFalse(_is_request(bytes(body), 10), index)

    def test_neighbouring_cmds_and_the_other_rows_do_not_match(self) -> None:
        # The ST1..ST4 status cmds on 0x92840747, the 0x032f seq row, and the
        # 0x0160 / 0x0162 neighbours never match.
        for cmd in (0x0159, 0x013D, 0x014C, 0x011A, 0x0160, 0x0162, 0x032F):
            body = bytearray(SVC_BODY)
            body[2] = cmd & 0xFF
            body[3] = cmd >> 8
            self.assertFalse(_is_request(bytes(body), 10), hex(cmd))

    def test_wrong_length_destination_or_short_raw_never_match(self) -> None:
        self.assertFalse(_is_request(SVC_BODY, 12))
        self.assertFalse(_is_request(SVC_BODY, 8))
        self.assertFalse(_is_request(SVC_BODY, 10, dst=0x909A015A))
        self.assertFalse(_is_request(SVC_BODY[:9], 10))


class SvcReplyTests(unittest.TestCase):
    def test_reply_is_twelve_bytes_with_status_zero_only(self) -> None:
        reply = _build_reply()
        self.assertEqual(len(reply), SVC_REPLY_LEN)
        self.assertEqual(int.from_bytes(reply[8:12], "little"), 0)
        self.assertEqual(reply[:8], bytes(8))

    def test_guest_accepts_the_status_zero_reply(self) -> None:
        self.assertTrue(_guest_accepts(_build_reply()))

    def test_bytes_outside_the_status_word_are_not_read(self) -> None:
        # outlen 0xc: the sender reads only +0x08..+0x0b.
        reply = bytearray(_build_reply())
        reply[0] = 0xAA
        reply[4] = 0x55
        reply[0x0C - 1] = 0x00
        self.assertTrue(_guest_accepts(bytes(reply)))

    def test_guest_refuses_a_nonzero_status(self) -> None:
        for status in (1, 2, 0xEFFFFFFF):
            reply = bytearray(_build_reply())
            reply[8:12] = status.to_bytes(4, "little")
            self.assertFalse(_guest_accepts(bytes(reply)), hex(status))

    def test_out_of_range_input_still_sends_mode_zero(self) -> None:
        # The observed byte 0 is consistent with input 4 or an out-of-range input.
        self.assertEqual(_mode_byte(4), 0)
        self.assertEqual(_mode_byte(5), 0)
        self.assertEqual(_mode_byte(0), 1)
        self.assertEqual(_mode_byte(1), 2)
        self.assertEqual(_mode_byte(2), 4)
        self.assertEqual(_mode_byte(3), 3)


class SvcSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.matcher = _body(cls.src, "static bool a6700_cp_svc9284_is_request(")
        cls.builder = _body(cls.src,
                            "static void a6700_cp_svc9284_build_reply(")
        # The new block sits in the shared 0x909A015A / 0x92840747 case, ahead
        # of the cp-adf-016a block and the cp-seq shape dispatch.
        cls.shared = _case(cls.classify, "case A6700_CP_SEQ_HDMI_QID:",
                           "        default:")

    def test_constants_and_act(self) -> None:
        self.assertRegex(self.src, r"#define A6700_CP_SVC9284_LEN\s+10U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC9284_REPLY_LEN\s+12U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC9284_BOUND\s+8U")
        self.assertIn("A6700_CP_ACT_SVC9284,", self.src)

    def test_matcher_clauses_are_exact(self) -> None:
        for check in ("r->len == A6700_CP_SVC9284_LEN",
                      "r->w[0] == 0x0161200DU",
                      "r->w[1] == 0x8001000AU",
                      "r->raw[8] <= 4U",
                      "r->raw[9] == 0x00U"):
            self.assertIn(check, self.matcher, check)

    def test_reply_builder_writes_status_only(self) -> None:
        self.assertIn("stl_le_p(out + 0x08, 0);", self.builder)
        self.assertIn("memset(out, 0, A6700_CP_SVC9284_REPLY_LEN);", self.builder)
        self.assertNotIn("out[0x0c]", self.builder)

    def test_new_block_is_gated_and_precedes_016a_and_the_seq_shape(self) -> None:
        gate = ("if (r->dst == A6700_CP_ADF_QID && s->adf_svc9284 &&\n"
                "                s->adf_status_reply && s->stage >= 3 &&\n"
                "                a6700_cp_svc9284_is_request(r)) {")
        self.assertIn(gate, self.shared)
        act = self.shared.index("return A6700_CP_ACT_SVC9284;")
        self.assertLess(self.shared.index(gate), act)
        self.assertLess(act, self.shared.index("cp-adf-016a-reply=on: the panelevf"))
        self.assertLess(act, self.shared.index("if (s->seq_reply && s->stage >= 3)"))

    def test_src_and_bound_refusals_are_named(self) -> None:
        self.assertIn("0x92840747 cmd 0x0161 with reply qid 0", self.shared)
        self.assertIn("if (s->svc9284_acks >= A6700_CP_SVC9284_BOUND) {",
                      self.shared)
        self.assertIn("0x92840747 cmd 0x0161: bounded at 8 replies", self.shared)

    def test_publisher_and_need_msg(self) -> None:
        self.assertIn("act == A6700_CP_ACT_SVC9284 ||", self.src)
        self.assertIn("act == A6700_CP_ACT_SVC9284) {\n                m->len = "
                      "A6700_CP_SVC9284_REPLY_LEN;", self.src)
        self.assertIn("m->src = A6700_CP_ADF_QID;\n", self.src)
        self.assertIn("a6700_cp_svc9284_build_reply(m->data);", self.src)
        self.assertIn('act == A6700_CP_ACT_SVC9284 ? "SVC 0x92840747" :', self.src)

    def test_property_is_registered_default_off_and_requires_status_reply(self) -> None:
        self.assertRegex(
            self.src,
            r'object_class_property_add_bool\(oc, "cp-adf-svc9284",\s*'
            r"sony_a6700_get_cp_adf_svc9284,\s*sony_a6700_set_cp_adf_svc9284\);")
        self.assertIn('object_class_property_set_description(oc, "cp-adf-svc9284"',
                      self.src)
        self.assertIn("bool cp_adf_svc9284;", self.src)
        self.assertIn("bool adf_svc9284;", self.src)
        self.assertIn("cp->adf_svc9284 = ms->cp_adf_svc9284;", self.src)
        self.assertIn("if (ms->cp_adf_svc9284 && !ms->cp_adf_status_reply) {",
                      self.src)

    def test_counters_exist_and_log_the_ack_and_reply(self) -> None:
        self.assertIn("unsigned svc9284_acks;", self.src)
        self.assertIn("unsigned svc9284_replies;", self.src)
        self.assertIn("s->svc9284_acks++;", self.src)
        self.assertIn("s->svc9284_replies++;", self.src)
        self.assertIn("replied svc 0x92840747 cmd 0x0161", self.src)

    def test_no_svc909a_identifier_in_the_new_block(self) -> None:
        # The 0x92840747 block must not reuse the 0x909A015A state or reply src.
        self.assertNotIn("A6700_CP_SVC909A_QID", self.matcher + self.builder)
        self.assertNotIn("svc909a", self.matcher + self.builder)


if __name__ == "__main__":
    unittest.main()
