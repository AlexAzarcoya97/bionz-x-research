"""Source-level checks for the E9307 row 0x90030001 pid 0x401c (cp-adf-img401c).

Same pattern as tests/test_a6700_cp_svc9004.py and
tests/test_a6700_cp_img_ack.py: the machine source is read (no QEMU process,
firmware or camera input), the matcher is transcribed field for field, and the
guest-side contract is transcribed from the appFw.so decode:

  * the id 0x401c is PID_SET_SHUT_DRIVE (id-table registration at Ghidra
    0x1995bf0/0x1995bf8 -> name 0x41b3869);
  * the only sender is FUN_035fe984,
    infra_wrapper_imaging::detail::set_shut_drive(set_shut_drive_in_t&,
    set_shut_drive_out_t&).  It writes +0x00 = 5, +0x02 = 0x401c,
    +0x04 = in[0], +0x08 = in[1] & 0xff, +0x09 = (in[2] == 1), and calls
    execute_infra_cmd_i FUN_035f2360(0x90030001, body, 0xc, 0, 0, 0) with a
    NULL reply buffer: no future, no pid key, no wait.  The output struct is
    written 0 unconditionally;
  * the live body 05 00 1c 40 03 00 00 80 00 00 00 00 is in =
    {0x80000003, 0, 0};
  * the CP never receives on 0x90030001 (E9270 section 6.1 census) and never
    sends a completion for this pid, so the row is ack-only: no completion is
    invented;
  * the row is behind cp-adf-img401c, which requires cp-adf-status-reply=on
    and cp-img-set-ack=on at stage 3; with the property off the row keeps the
    byte-identical E9274 refusal.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

QID = 0x90030001
SRC_QID = 0x80020002
LEN = 12
PID = 0x401C
W1 = 0x80000003
W2 = 0x00000000
BOUND = 8

# E9305 run-9004-svc-on-b/model.log:617 (idx 31).
LIVE_BODY = bytes([0x05, 0x00, 0x1C, 0x40, 0x03, 0x00, 0x00, 0x80,
                   0x00, 0x00, 0x00, 0x00])


def _is_request(raw: bytes, length: int, dst: int = QID,
                src: int = SRC_QID) -> bool:
    """The a6700_cp_img401c_is_request() predicate, field for field."""
    if dst != QID or length != LEN or len(raw) < LEN or src != SRC_QID:
        return False
    if raw[0] != 0x05 or raw[1] != 0x00 or raw[2] != 0x1C or raw[3] != 0x40:
        return False
    return (int.from_bytes(raw[4:8], "little") == W1 and
            int.from_bytes(raw[8:12], "little") == W2)


def _sender_body(in0: int, in1: int, in2: int) -> bytes:
    """FUN_035fe984: the 12-byte body set_shut_drive builds.

    +0x00 u8 5, +0x02 u16 0x401c, +0x04 u32 in[0],
    +0x08 u8 in[1], +0x09 u8 (in[2] == 1), everything else zero.  in[2]
    values above 1 take the assert branch and are still sent.
    """
    body = bytearray(LEN)
    body[0x00] = 0x05
    body[0x02:0x04] = PID.to_bytes(2, "little")
    body[0x04:0x08] = in0.to_bytes(4, "little")
    body[0x08] = in1 & 0xFF
    if in2 == 1:
        body[0x09] = 0x01
    return bytes(body)


class Img401cMatcherTests(unittest.TestCase):
    def test_live_body_matches(self) -> None:
        self.assertTrue(_is_request(LIVE_BODY, LEN))

    def test_live_body_is_the_sender_encoding_of_the_observed_input(self) -> None:
        self.assertEqual(_sender_body(0x80000003, 0, 0), LIVE_BODY)

    def test_header_is_pinned(self) -> None:
        for index, value in ((0, 0x04), (0, 0x06), (1, 0x01), (2, 0x1B),
                             (2, 0x1D), (3, 0x41), (3, 0x00)):
            body = bytearray(LIVE_BODY)
            body[index] = value
            self.assertFalse(_is_request(bytes(body), LEN), (index, value))

    def test_body_words_are_exact(self) -> None:
        for index in range(4, LEN):
            body = bytearray(LIVE_BODY)
            body[index] ^= 0x01
            self.assertFalse(_is_request(bytes(body), LEN), index)

    def test_neighbouring_pids_do_not_match(self) -> None:
        for pid in (0x401B, 0x401D, 0x4013, 0x402A, 0x40B8, 0x403D):
            body = bytearray(LIVE_BODY)
            body[2:4] = pid.to_bytes(2, "little")
            self.assertFalse(_is_request(bytes(body), LEN), hex(pid))

    def test_wrong_length_never_matches(self) -> None:
        self.assertFalse(_is_request(LIVE_BODY, 8))
        self.assertFalse(_is_request(LIVE_BODY, 16))
        self.assertFalse(_is_request(LIVE_BODY[:11], LEN))
        self.assertFalse(_is_request(LIVE_BODY + b"\x00", 13))

    def test_wrong_destination_or_source_never_matches(self) -> None:
        self.assertFalse(_is_request(LIVE_BODY, LEN, dst=0x90040193))
        for src in (0, 0x90030001, 0x80020003, 0x81CF61D0):
            self.assertFalse(_is_request(LIVE_BODY, LEN, src=src), hex(src))

    def test_sender_variants_outside_the_observed_input_never_match(self) -> None:
        # in[0] is a config word, in[1] a byte and in[2] a 0/1 flag; only the
        # observed combination is pinned (fail-closed: a different boot trips).
        for in0, in1, in2 in ((0x80000000, 0, 0), (0x80000003, 1, 0),
                              (0x80000003, 0, 1), (0x80000001, 0, 0),
                              (0x00000003, 0, 0)):
            self.assertFalse(_is_request(_sender_body(in0, in1, in2), LEN),
                             (hex(in0), in1, in2))

    def test_sender_encode_is_reproducible_for_the_live_row(self) -> None:
        body = _sender_body(0x80000003, 0, 0)
        self.assertEqual(body.hex(), "05001c400300008000000000")


class Img401cNoCompletionTests(unittest.TestCase):
    """The AP sender never waits, so a completion must not be invented."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")

    def test_no_reply_builder_or_reply_length_exists(self) -> None:
        self.assertNotIn("a6700_cp_img401c_build_reply", self.src)
        self.assertNotIn("A6700_CP_IMG401C_REPLY_LEN", self.src)

    def test_act_is_not_in_the_need_msg_list(self) -> None:
        need = self.src[self.src.index("need_msg = act == A6700_CP_ACT_CMD4"):]
        need = need[:need.index(";")]
        self.assertNotIn("A6700_CP_ACT_IMG_401C", need)
        self.assertNotIn("A6700_CP_ACT_IMG_SET", need)

    def test_no_publisher_branch_for_the_act(self) -> None:
        self.assertNotIn("act == A6700_CP_ACT_IMG_401C) {\n"
                         "                m->len", self.src)

    def test_ack_suffix_says_ack_only(self) -> None:
        self.assertIn('" (img-401c: send-only PID set 0x401c set_shut_drive, "\n'
                      '                     "ack only; CP-side store not modelled)"',
                      self.src)

    def test_ack_log_names_the_row_and_the_bound(self) -> None:
        self.assertIn("a6700-cp: img-401c ack (PID 0x401c set_shut_drive, ",
                      self.src)
        self.assertIn("nothing published (img-401c acks %u/%u)", self.src)


class Img401cSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.matcher = _body(cls.src, "static bool a6700_cp_img401c_is_request(")

    def test_constants_and_act(self) -> None:
        for name, value in (("A6700_CP_IMG401C_PID", "0x401cU"),
                            ("A6700_CP_IMG401C_W1", "0x80000003U"),
                            ("A6700_CP_IMG401C_W2", "0x00000000U"),
                            ("A6700_CP_IMG401C_BOUND", "8U")):
            self.assertRegex(self.src, rf"#define {name}\s+{value}")
        self.assertIn("A6700_CP_ACT_IMG_401C,", self.src)

    def test_matcher_clauses_are_exact(self) -> None:
        for check in ("r->dst == A6700_CP_IMG_SET_QID",
                      "r->len == A6700_CP_IMG_SET_LEN",
                      "r->rawlen >= A6700_CP_IMG_SET_LEN",
                      "r->src == A6700_CP_IMG_SET_SRC",
                      "r->raw[0] == 0x05U", "r->raw[1] == 0x00U",
                      "r->raw[2] == 0x1cU", "r->raw[3] == 0x40U",
                      "r->w[1] == A6700_CP_IMG401C_W1",
                      "r->w[2] == A6700_CP_IMG401C_W2"):
            self.assertIn(check, self.matcher, check)
        self.assertNotRegex(self.matcher, r"r->w\[[12]\]\s*&")
        self.assertNotIn("a6700_cp_read", self.matcher)

    def test_case_is_gated_and_falls_through_when_off(self) -> None:
        case = self.classify[self.classify.index("case A6700_CP_IMG_SET_QID:"):]
        case = case[:case.index("        default:")]
        # The E9274 gate stays first: flag off or stage < 3 is its refusal.
        self.assertIn("if (!s->img_set_ack || s->stage < 3) {", case)
        # The new row is checked after the four-row matcher returns -1 and
        # before that mismatch becomes the E9305 tripwire, so with the flag off
        # the row keeps the byte-identical refusal.
        self.assertIn("if (s->adf_img401c &&", case)
        self.assertIn("(r->w[0] >> 16) == A6700_CP_IMG401C_PID) {", case)
        self.assertLess(case.index("s->adf_img401c"),
                        case.index('r->why = "0x90030001: not one of the four '
                                   'decoded "'))
        self.assertIn("return A6700_CP_ACT_IMG_401C;", case)
        self.assertEqual(case.count("return A6700_CP_ACT_IMG_SET;"), 1)

    def test_gate_requires_status_reply_stage_and_bound(self) -> None:
        case = self.classify[self.classify.index("case A6700_CP_IMG_SET_QID:"):]
        case = case[:case.index("        default:")]
        block = case[case.index("s->adf_img401c"):]
        self.assertIn('r->why = "0x90030001 pid 0x401c (set_shut_drive): "',
                      block)
        self.assertIn('"cp-adf-img401c needs cp-adf-status-reply=on";', block)
        self.assertIn("if (s->img401c_acks >= A6700_CP_IMG401C_BOUND) {", block)
        self.assertIn("at 8 acks, no more", block)
        self.assertIn("r->img_set_tripwire = true;", block)
        # Every refusal breaks before the act is returned.
        self.assertLess(block.index("if (!a6700_cp_img401c_is_request(r))"),
                        block.index("return A6700_CP_ACT_IMG_401C;"))

    def test_property_is_registered_default_off_and_requires_both_gates(self) -> None:
        self.assertRegex(
            self.src,
            r'object_class_property_add_bool\(oc, "cp-adf-img401c",\s*'
            r"sony_a6700_get_cp_adf_img401c,\s*"
            r"sony_a6700_set_cp_adf_img401c\);")
        desc = self.src[self.src.index('object_class_property_set_description('
                                       'oc, "cp-adf-img401c"'):
                        self.src.index('object_class_property_add_bool('
                                       'oc, "cp-dmatx"')]
        for token in ("0x90030001", "0x401c", "PID_SET_SHUT_DRIVE",
                      "05 00 1c 40", "0x80020002", "LOW send-ack",
                      "execute_infra_cmd_i with a NULL",
                      "reply buffer, so no reply exists",
                      "cp-adf-status-reply=on", "cp-img-set-ack=on",
                      "default: off"):
            self.assertIn(token, desc, token)
        self.assertIn("bool cp_adf_img401c;", self.src)
        self.assertIn("bool adf_img401c;", self.src)
        self.assertIn("cp->adf_img401c = ms->cp_adf_img401c;", self.src)
        self.assertIn("if (ms->cp_adf_img401c &&\n"
                      "        (!ms->cp_adf_status_reply || "
                      "!ms->cp_img_set_ack)) {", self.src)

    def test_counters_and_heartbeat(self) -> None:
        self.assertIn("unsigned img401c_acks;", self.src)
        self.assertIn("s->img401c_acks++;", self.src)
        self.assertIn("if (s->adf_img401c) {\n"
                      '            snprintf(img401c, sizeof(img401c), '
                      '" img-401c acks %u",', self.src)
        self.assertIn("imgset, img401c, adfstatus,", self.src)

    def test_stage_note_and_no_second_imaging_case(self) -> None:
        self.assertIn("cp->adf_img401c && cp->stage < 3", self.src)
        self.assertIn("the 0x90030001 pid 0x401c ack stays", self.src)
        self.assertEqual(self.classify.count("case A6700_CP_IMG_SET_QID:"), 1)

    def test_seq_reply_table_still_owns_only_its_two_rows(self) -> None:
        start = self.src.index("static const A6700CpSeqRow a6700_cp_seq_rows[")
        table = self.src[start:self.src.index("\n};", start)]
        self.assertNotIn("0x90030001", table)
        self.assertNotIn("0x401c", table)


if __name__ == "__main__":
    unittest.main()
