"""Source-level checks for the E9314 row 0x90040193 pid 0x4037 (cp-adf-svc9004-4037).

Same pattern as tests/test_a6700_cp_svc9004.py and
tests/test_a6700_cp_adf_img401c.py: the machine source is read (no QEMU
process, firmware or camera input), the matcher is transcribed field for
field, and the guest- and CP-side contracts are transcribed from the decode:

  * the id 0x4037 is PID_SET_STILL_UNLOCK (id-table registration at Ghidra
    0x1995e80 -> name 0x41b3a89);
  * the only sender is FUN_035f6864,
    infra_wrapper_imaging::detail::set_still_unlock(set_still_unlock_in_t&,
    set_still_unlock_out_t&).  It writes +0x00 = 0x40370005, +0x04 = in[0],
    +0x08 = a byte chosen by an 11-entry jump table on in[1], and
    +0x0c = in[2], then calls execute_infra_cmd_i
    FUN_035f2360(0x90040193, body, 0x10, 0, 0, 0) with a NULL reply buffer
    and reply length 0: no future, no pid key, no wait.  The output struct is
    written 0 unconditionally;
  * the live body 05 00 37 40 0a 00 00 80 12 00 00 00 ff ff ff ff is
    in = {0x8000000a, 2, 0xffffffff} (selector 2 -> 0x12);
  * the CP receiver FUN_0044d904 dispatches pid 0x4037 to FUN_00ac534e,
    which reads the request and logs but never calls the reply allocator, so
    the row is ack-only: no completion is invented;
  * the row is behind cp-adf-svc9004-4037, which requires cp-adf-svc9004=on
    (which requires cp-adf-status-reply=on) at stage 3; with the opt-in off
    the row keeps the byte-identical E9305/E9310 refusal.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

QID = 0x90040193
SRC_QID = 0x80020002
LEN = 16
PID = 0x4037
W1 = 0x8000000A
W2 = 0x00000012
W3 = 0xFFFFFFFF
BOUND = 8

# E9310 run-imgqueue-on/model.log:642 (idx 38).
LIVE_BODY = bytes([0x05, 0x00, 0x37, 0x40, 0x0A, 0x00, 0x00, 0x80,
                   0x12, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF])

# FUN_035f6864: case selector -> the byte stored at +0x08.
SELECTOR_TABLE = {0: 0x02, 1: 0x15, 2: 0x12, 3: 0x0D, 4: 0x14, 5: 0x04,
                  6: 0x16, 7: 0x13, 8: 0x0E, 9: 0x11, 10: 0x03}


def _is_request(raw: bytes, length: int, dst: int = QID,
                src: int = SRC_QID) -> bool:
    """The a6700_cp_svc9004_4037_is_request() predicate, field for field."""
    if dst != QID or length != LEN or len(raw) < LEN or src != SRC_QID:
        return False
    if raw[0] != 0x05 or raw[1] != 0x00 or raw[2] != 0x37 or raw[3] != 0x40:
        return False
    return (int.from_bytes(raw[4:8], "little") == W1 and
            int.from_bytes(raw[8:12], "little") == W2 and
            int.from_bytes(raw[12:16], "little") == W3)


def _sender_body(in0: int, selector: int, in2: int) -> bytes:
    """FUN_035f6864: the 16-byte body set_still_unlock builds.

    +0x00 u32 0x40370005, +0x04 u32 in[0], +0x08 u8 SELECTOR_TABLE[selector],
    +0x09..+0x0b zero, +0x0c u32 in[2].  A selector above 10 takes the assert
    branch, which skips the strb, so +0x08 keeps the zeroed buffer's 0.
    """
    body = bytearray(LEN)
    body[0x00] = 0x05
    body[0x02:0x04] = PID.to_bytes(2, "little")
    body[0x04:0x08] = in0.to_bytes(4, "little")
    body[0x08] = SELECTOR_TABLE.get(selector, 0x00)
    body[0x0C:0x10] = in2.to_bytes(4, "little")
    return bytes(body)


class Svc9004_4037MatcherTests(unittest.TestCase):
    def test_live_body_matches(self) -> None:
        self.assertTrue(_is_request(LIVE_BODY, LEN))

    def test_live_body_is_the_sender_encoding_of_the_observed_input(self) -> None:
        self.assertEqual(_sender_body(0x8000000A, 2, 0xFFFFFFFF), LIVE_BODY)

    def test_header_is_pinned(self) -> None:
        for index, value in ((0, 0x04), (1, 0x01), (2, 0x36), (2, 0x38),
                             (3, 0x41), (3, 0x00)):
            body = bytearray(LIVE_BODY)
            body[index] = value
            self.assertFalse(_is_request(bytes(body), LEN), (index, value))

    def test_body_words_are_exact(self) -> None:
        for index in range(4, LEN):
            body = bytearray(LIVE_BODY)
            body[index] ^= 0x01
            self.assertFalse(_is_request(bytes(body), LEN), index)

    def test_neighbouring_pids_do_not_match(self) -> None:
        for pid in (0x4036, 0x4038, 0x4039, 0x403D, 0x401C, 0x404E):
            body = bytearray(LIVE_BODY)
            body[2:4] = pid.to_bytes(2, "little")
            self.assertFalse(_is_request(bytes(body), LEN), hex(pid))

    def test_wrong_length_never_matches(self) -> None:
        self.assertFalse(_is_request(LIVE_BODY, 12))
        self.assertFalse(_is_request(LIVE_BODY, 20))
        self.assertFalse(_is_request(LIVE_BODY[:15], LEN))
        self.assertFalse(_is_request(LIVE_BODY + b"\x00", 17))

    def test_wrong_destination_or_source_never_matches(self) -> None:
        self.assertFalse(_is_request(LIVE_BODY, LEN, dst=0x90030001))
        for src in (0, 0x90030001, 0x80020003, 0x81CF61D0):
            self.assertFalse(_is_request(LIVE_BODY, LEN, src=src), hex(src))

    def test_other_selector_bytes_never_match(self) -> None:
        # The matcher pins the observed +0x08 = 0x12; every other selector the
        # sender can produce is fail-closed, as is the assert (>= 11) branch.
        for selector, byte in SELECTOR_TABLE.items():
            if selector == 2:
                continue
            body = bytearray(LIVE_BODY)
            body[0x08] = byte
            self.assertFalse(_is_request(bytes(body), LEN), selector)
        assert_body = bytearray(LIVE_BODY)
        assert_body[0x08] = 0x00
        self.assertFalse(_is_request(bytes(assert_body), LEN), "assert")
        self.assertEqual(_sender_body(0x8000000A, 11, 0xFFFFFFFF)[0x08], 0x00)

    def test_other_config_words_never_match(self) -> None:
        for in0, in2 in ((0x80000000, 0xFFFFFFFF), (0x8000000A, 0),
                         (0, 0), (0x8000000B, 0xFFFFFFFF)):
            self.assertFalse(_is_request(_sender_body(in0, 2, in2), LEN),
                             (hex(in0), hex(in2)))

    def test_sender_encode_is_reproducible_for_the_live_row(self) -> None:
        self.assertEqual(_sender_body(0x8000000A, 2, 0xFFFFFFFF).hex(),
                         "05003740" "0a000080" "12000000" "ffffffff")


class Svc9004_4037NoCompletionTests(unittest.TestCase):
    """The AP sender never waits, so a completion must not be invented."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")

    def test_no_reply_builder_or_reply_length_exists(self) -> None:
        self.assertNotIn("a6700_cp_svc9004_4037_build_reply", self.src)
        self.assertNotIn("A6700_CP_SVC9004_4037_REPLY_LEN", self.src)

    def test_act_is_not_in_the_need_msg_list(self) -> None:
        need = self.src[self.src.index("need_msg = act == A6700_CP_ACT_CMD4"):]
        need = need[:need.index(";")]
        self.assertNotIn("A6700_CP_ACT_SVC9004_4037", need)
        self.assertNotIn("A6700_CP_ACT_IMG_QUEUE", need)

    def test_no_publisher_branch_for_the_act(self) -> None:
        self.assertNotIn("act == A6700_CP_ACT_SVC9004_4037) {\n"
                         "                m->len", self.src)

    def test_ack_suffix_says_ack_only(self) -> None:
        self.assertIn('" (svc9004-4037: send-only PID set 0x4037 "\n'
                      '                     "set_still_unlock, ack only; '
                      'CP-side store not modelled)"', self.src)

    def test_ack_log_names_the_row_and_the_bound(self) -> None:
        self.assertIn("a6700-cp: svc 0x90040193 ack (pid 0x4037 ", self.src)
        self.assertIn("send-only PID set consumed, nothing ", self.src)
        self.assertIn("published (svc9004-4037 acks %u/%u)", self.src)


class Svc9004_4037SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.matcher = _body(
            cls.src, "static bool a6700_cp_svc9004_4037_is_request(")

    def test_constants_and_act(self) -> None:
        for name, value in (("A6700_CP_SVC9004_4037_PID", "0x4037U"),
                            ("A6700_CP_SVC9004_4037_W1", "0x8000000aU"),
                            ("A6700_CP_SVC9004_4037_W2", "0x00000012U"),
                            ("A6700_CP_SVC9004_4037_W3", "0xffffffffU"),
                            ("A6700_CP_SVC9004_4037_BOUND", "8U")):
            self.assertRegex(self.src, rf"#define {name}\s+{value}")
        self.assertIn("A6700_CP_ACT_SVC9004_4037,", self.src)

    def test_matcher_clauses_are_exact(self) -> None:
        for check in ("r->len == A6700_CP_SVC9004_LEN",
                      "r->rawlen >= A6700_CP_SVC9004_LEN",
                      "r->raw[0] == 0x05U", "r->raw[1] == 0x00U",
                      "r->raw[2] == 0x37U", "r->raw[3] == 0x40U",
                      "r->w[1] == A6700_CP_SVC9004_4037_W1",
                      "r->w[2] == A6700_CP_SVC9004_4037_W2",
                      "r->w[3] == A6700_CP_SVC9004_4037_W3"):
            self.assertIn(check, self.matcher, check)
        self.assertNotRegex(self.matcher, r"r->w\[[123]\]\s*&")
        self.assertNotIn("a6700_cp_read", self.matcher)

    def test_case_is_gated_and_falls_through_when_off(self) -> None:
        case = self.classify[self.classify.index("case A6700_CP_SVC9004_QID:"):]
        case = case[:case.index("        default:")]
        # The E9305 outer gate stays first: no svc9004 / no status reply /
        # stage < 3 keeps the prior generic refusal.
        self.assertIn("if (!s->adf_svc9004 || !s->adf_status_reply || "
                      "s->stage < 3) {", case)
        self.assertIn('r->why = "destination not in the allow-list";', case)
        # The pid 0x4037 row is checked before the 0x403d matcher, so with the
        # opt-in off the byte-identical E9305/E9310 refusal still runs.
        self.assertIn("if (s->adf_svc9004_4037 &&", case)
        self.assertIn("(r->w[0] >> 16) == A6700_CP_SVC9004_4037_PID) {", case)
        self.assertLess(case.index("s->adf_svc9004_4037"),
                        case.index('r->why = "0x90040193: not the pid 0x403d '))
        self.assertIn("return A6700_CP_ACT_SVC9004_4037;", case)
        self.assertEqual(case.count("return A6700_CP_ACT_SVC9004;"), 1)

    def test_gate_requires_the_src_and_bound(self) -> None:
        case = self.classify[self.classify.index("case A6700_CP_SVC9004_QID:"):]
        case = case[:case.index("        default:")]
        block = case[case.index("s->adf_svc9004_4037"):]
        self.assertIn("if (!a6700_cp_svc9004_4037_is_request(r)) {", block)
        self.assertIn("if (r->src != A6700_CP_SVC9004_SRC_QID) {", block)
        self.assertIn("if (s->svc9004_4037_acks >= "
                      "A6700_CP_SVC9004_4037_BOUND) {", block)
        self.assertIn("bounded at 8 acks, no ", block)
        self.assertIn("more\";", block)
        # Every refusal breaks before the act is returned.
        self.assertLess(block.index("if (!a6700_cp_svc9004_4037_is_request(r))"),
                        block.index("return A6700_CP_ACT_SVC9004_4037;"))

    def test_property_is_registered_default_off_and_requires_svc9004(self) -> None:
        self.assertRegex(
            self.src,
            r'object_class_property_add_bool\(oc, "cp-adf-svc9004-4037",\s*'
            r"sony_a6700_get_cp_adf_svc9004_4037,\s*"
            r"sony_a6700_set_cp_adf_svc9004_4037\);")
        desc = self.src[self.src.index(
            'object_class_property_set_description(oc, "cp-adf-svc9004-4037"'):
            self.src.index('object_class_property_add_bool('
                           'oc, "cp-adf-img401c"')]
        for token in ("0x90040193", "0x4037", "PID_SET_STILL_UNLOCK",
                      "05 00 37 40", "0x80020002", "LOW",
                      "execute_infra_cmd_i with a NULL",
                      "publishes nothing, so no ",
                      "reply exists or is invented",
                      "cp-adf-svc9004=on", "default: off"):
            self.assertIn(token, desc, token)
        self.assertIn("bool cp_adf_svc9004_4037;", self.src)
        self.assertIn("bool adf_svc9004_4037;", self.src)
        self.assertIn("cp->adf_svc9004_4037 = ms->cp_adf_svc9004_4037;",
                      self.src)
        self.assertIn("if (ms->cp_adf_svc9004_4037 &&\n"
                      "        (!ms->cp_adf_svc9004 || "
                      "!ms->cp_adf_status_reply)) {", self.src)

    def test_counters_and_receipt(self) -> None:
        self.assertIn("unsigned svc9004_4037_acks;", self.src)
        self.assertIn("s->svc9004_4037_acks++;", self.src)
        self.assertIn("bool seen_svc9004_4037;", self.src)
        self.assertIn("s->seen_svc9004_4037 = true;", self.src)

    def test_stage_note_and_no_second_imaging_case(self) -> None:
        self.assertIn("cp->adf_svc9004_4037 && cp->stage < 3", self.src)
        self.assertIn("the 0x90040193 pid 0x4037", self.src)
        self.assertEqual(self.classify.count("case A6700_CP_SVC9004_QID:"), 1)


if __name__ == "__main__":
    unittest.main()
