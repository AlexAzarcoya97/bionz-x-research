"""Source-level checks for the E9305 row 0x90040193 pid 0x403d (opt-in cp-adf-svc9004).

Same pattern as tests/test_a6700_cp_svc9284.py: the machine source is read
(no QEMU process, firmware or camera input), the matcher and the reply builder
are transcribed field for field, and the guest- and CP-side contracts are
transcribed too:

  * request: len 16, u16 0x0005 | u16 0x403d | u32 value | u32 mode | u8
    enable | 0 0 0, where the sender FUN_035f6b94 writes mode as 0x00008000
    or 0x00200000 and enable as 0 or 1 from a 6-entry jump table, and the
    request src is the fixed AP imaging queue 0x80020002;
  * the sender waits through execute_infra_cmd_i FUN_035f2360 (out != NULL,
    outlen 0xc): a future keyed by the pid 0x403d is completed by the AP
    imaging receive loop FUN_035edfb4, which keys the reply on u16[+0x02];
  * the CP handler FUN_0044d904 receives on 0x90040193, dispatches pid 0x403d
    to FUN_00ac4fa2 and replies only when the request src is 0x80020002;
    FUN_00ac7e68 (FUN_0062bdaa src 0x90040193, dst 0x80020002, len 0xc)
    writes type 1, pid 0x403d, the request value echoed at +4, and status
    0x0000F000 at +8, which is exactly the sender's success compare;
  * the row is behind cp-adf-svc9004, which requires cp-adf-status-reply=on
    and stage 3; with the property off the destination keeps its prior
    generic refusal.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

SVC_QID = 0x90040193
SRC_QID = 0x80020002
REPLY_LEN = 12
STATUS = 0x0000F000

# E9305: the observed body (run-9284-svc-on/run.out:127143, idx 30).
SVC_BODY = bytes([0x05, 0x00, 0x3D, 0x40, 0x02, 0x00, 0x00, 0x80,
                  0x00, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00])

MODE_TABLE = {0: (0x00008000, 1), 1: (0x00008000, 0),
              2: (0x00200000, 1), 3: (0x00200000, 0),
              4: (0x00200000, 1), 5: (0x00200000, 0)}


def _mode_enable(selector: int) -> tuple[int, int]:
    """The (mode, enable) pair FUN_035f6b94 writes for a selector byte."""
    return MODE_TABLE[selector]


def _is_request(raw: bytes, length: int, src: int = SRC_QID) -> bool:
    """The a6700_cp_svc9004_is_request() predicate, plus the caller's dst/src checks."""
    del src  # the matcher's caller checks dst; the classify block checks src
    if length != 16 or len(raw) < 16:
        return False
    if raw[0] != 0x05 or raw[1] != 0x00 or raw[2] != 0x3D or raw[3] != 0x40:
        return False
    mode = int.from_bytes(raw[8:12], "little")
    return (mode in (0x00008000, 0x00200000) and raw[12] <= 1 and
            raw[13] == 0 and raw[14] == 0 and raw[15] == 0)


def _build_reply(request: bytes) -> bytes:
    """a6700_cp_svc9004_build_reply(): type 1, pid, echo, status 0xF000."""
    out = bytearray(REPLY_LEN)
    out[0x00] = 0x01
    out[0x02:0x04] = (0x403D).to_bytes(2, "little")
    out[0x04:0x08] = request[0x04:0x08]
    out[0x08:0x0C] = STATUS.to_bytes(4, "little")
    return bytes(out)


def _guest_result(reply: bytes) -> int:
    """FUN_035f6b94: stores (reply +0x08 != 0x0000F000); 0 is success."""
    return 0 if int.from_bytes(reply[0x08:0x0C], "little") == STATUS else 1


def _future_key(reply: bytes) -> int:
    """FUN_035edfb4: a type != 0x11 message is keyed by u16[+0x02]."""
    return int.from_bytes(reply[0x02:0x04], "little")


class Svc9004RequestMatcherTests(unittest.TestCase):
    def test_live_body_matches(self) -> None:
        self.assertTrue(_is_request(SVC_BODY, 16))

    def test_every_mode_and_enable_the_sender_can_write_matches(self) -> None:
        for selector in range(6):
            mode, enable = _mode_enable(selector)
            body = bytearray(SVC_BODY)
            body[8:12] = mode.to_bytes(4, "little")
            body[12] = enable
            self.assertTrue(_is_request(bytes(body), 16), selector)

    def test_mode_outside_the_sender_set_never_matches(self) -> None:
        for mode in (0x00000000, 0x00008001, 0x0000F000, 0x00020000,
                     0x00200001, 0x80000000):
            body = bytearray(SVC_BODY)
            body[8:12] = mode.to_bytes(4, "little")
            self.assertFalse(_is_request(bytes(body), 16), hex(mode))

    def test_enable_above_one_never_matches(self) -> None:
        for enable in (2, 0x7F, 0x80, 0xFF):
            body = bytearray(SVC_BODY)
            body[12] = enable
            self.assertFalse(_is_request(bytes(body), 16), enable)

    def test_tail_three_bytes_must_be_zero(self) -> None:
        for index in (13, 14, 15):
            body = bytearray(SVC_BODY)
            body[index] = 0x01
            self.assertFalse(_is_request(bytes(body), 16), index)

    def test_header_is_pinned(self) -> None:
        for index, value in ((0, 0x04), (1, 0x01), (2, 0x3E), (3, 0x41)):
            body = bytearray(SVC_BODY)
            body[index] = value
            self.assertFalse(_is_request(bytes(body), 16), index)

    def test_wrong_length_never_matches(self) -> None:
        self.assertFalse(_is_request(SVC_BODY, 12))
        self.assertFalse(_is_request(SVC_BODY, 20))
        self.assertFalse(_is_request(SVC_BODY[:15], 16))

    def test_neighbouring_pids_do_not_match(self) -> None:
        for pid in (0x4036, 0x4039, 0x403C, 0x403E, 0x403F, 0x4040):
            body = bytearray(SVC_BODY)
            body[2:4] = pid.to_bytes(2, "little")
            self.assertFalse(_is_request(bytes(body), 16), hex(pid))

    def test_value_word_is_free(self) -> None:
        for value in (0, 1, 0xFFFFFFFF, 0x80000002, 0x40000000):
            body = bytearray(SVC_BODY)
            body[4:8] = value.to_bytes(4, "little")
            self.assertTrue(_is_request(bytes(body), 16), hex(value))


class Svc9004ReplyTests(unittest.TestCase):
    def test_reply_is_twelve_bytes_and_type_one(self) -> None:
        reply = _build_reply(SVC_BODY)
        self.assertEqual(len(reply), REPLY_LEN)
        self.assertEqual(reply[0], 0x01)
        self.assertEqual(_future_key(reply), 0x403D)

    def test_reply_status_is_the_guest_success_value(self) -> None:
        reply = _build_reply(SVC_BODY)
        self.assertEqual(int.from_bytes(reply[8:12], "little"), STATUS)
        self.assertEqual(_guest_result(reply), 0)

    def test_reply_echoes_the_request_value(self) -> None:
        for value in (0, 0x80000002, 0xDEADBEEF):
            body = bytearray(SVC_BODY)
            body[4:8] = value.to_bytes(4, "little")
            reply = _build_reply(bytes(body))
            self.assertEqual(reply[4:8], bytes(body)[4:8], hex(value))

    def test_guest_refuses_other_status_words(self) -> None:
        for status in (0, 1, 0x80000, 0xF001):
            reply = bytearray(_build_reply(SVC_BODY))
            reply[8:12] = status.to_bytes(4, "little")
            self.assertEqual(_guest_result(bytes(reply)), 1, hex(status))

    def test_echo_and_other_bytes_do_not_change_the_guest_result(self) -> None:
        reply = bytearray(_build_reply(SVC_BODY))
        reply[4] = 0xAA
        reply[6] = 0x55
        self.assertEqual(_guest_result(bytes(reply)), 0)

    def test_reply_key_is_the_pid_not_the_type(self) -> None:
        reply = _build_reply(SVC_BODY)
        self.assertEqual(_future_key(reply), 0x403D)
        self.assertNotEqual(_future_key(reply), reply[0])


class Svc9004SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.matcher = _body(cls.src, "static bool a6700_cp_svc9004_is_request(")
        cls.builder = _body(cls.src, "static void a6700_cp_svc9004_build_reply(")

    def test_constants_and_act(self) -> None:
        self.assertRegex(self.src, r"#define A6700_CP_SVC9004_QID\s+0x90040193U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC9004_SRC_QID\s+0x80020002U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC9004_LEN\s+16U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC9004_REPLY_LEN\s+12U")
        self.assertRegex(self.src, r"#define A6700_CP_SVC9004_BOUND\s+8U")
        self.assertIn("A6700_CP_ACT_SVC9004,", self.src)

    def test_matcher_clauses_are_exact(self) -> None:
        for check in ("r->len == A6700_CP_SVC9004_LEN",
                      "r->raw[0] == 0x05U", "r->raw[1] == 0x00U",
                      "r->raw[2] == 0x3dU", "r->raw[3] == 0x40U",
                      "r->w[2] == 0x00008000U",
                      "r->w[2] == 0x00200000U",
                      "r->raw[12] <= 1U",
                      "r->raw[13] == 0x00U", "r->raw[14] == 0x00U",
                      "r->raw[15] == 0x00U"):
            self.assertIn(check, self.matcher, check)

    def test_reply_builder_writes_the_cp_fields(self) -> None:
        self.assertIn("out[0x00] = 0x01;", self.builder)
        self.assertIn("stw_le_p(out + 0x02, 0x403d);", self.builder)
        self.assertIn("stl_le_p(out + 0x04, r->w[1]);", self.builder)
        self.assertIn("stl_le_p(out + 0x08, 0x0000F000U);", self.builder)

    def test_new_case_is_gated_and_keeps_the_default_refusal(self) -> None:
        case = self.classify[self.classify.index("case A6700_CP_SVC9004_QID:"):]
        self.assertIn("if (!s->adf_svc9004 || !s->adf_status_reply || "
                      "s->stage < 3) {", case)
        self.assertIn('r->why = "destination not in the allow-list";', case)
        self.assertLess(case.index("if (!s->adf_svc9004"),
                        case.index("return A6700_CP_ACT_SVC9004;"))

    def test_src_is_the_fixed_imaging_queue(self) -> None:
        self.assertIn("if (r->src != A6700_CP_SVC9004_SRC_QID) {",
                      self.classify)
        self.assertIn("request src is not the fixed", self.classify)
        self.assertIn("0x80020002", self.classify)

    def test_bound_refusal_is_named(self) -> None:
        self.assertIn("if (s->svc9004_acks >= A6700_CP_SVC9004_BOUND) {",
                      self.classify)
        self.assertIn("bounded at 8 replies, no more", self.classify)

    def test_publisher_and_need_msg(self) -> None:
        self.assertIn("act == A6700_CP_ACT_SVC9004 ||", self.src)
        self.assertIn("act == A6700_CP_ACT_SVC9004) {\n"
                      "                m->len = A6700_CP_SVC9004_REPLY_LEN;",
                      self.src)
        self.assertIn("m->src = A6700_CP_SVC9004_QID;", self.src)
        self.assertIn("a6700_cp_svc9004_build_reply(m->data, &r);", self.src)
        self.assertIn('act == A6700_CP_ACT_SVC9004 ? "SVC 0x90040193" :',
                      self.src)

    def test_property_is_registered_default_off_and_requires_status_reply(self) -> None:
        self.assertRegex(
            self.src,
            r'object_class_property_add_bool\(oc, "cp-adf-svc9004",\s*'
            r"sony_a6700_get_cp_adf_svc9004,\s*sony_a6700_set_cp_adf_svc9004\);")
        self.assertIn('object_class_property_set_description(oc, "cp-adf-svc9004"',
                      self.src)
        self.assertIn("bool cp_adf_svc9004;", self.src)
        self.assertIn("bool adf_svc9004;", self.src)
        self.assertIn("cp->adf_svc9004 = ms->cp_adf_svc9004;", self.src)
        self.assertIn("if (ms->cp_adf_svc9004 && !ms->cp_adf_status_reply) {",
                      self.src)

    def test_counters_exist_and_log_the_ack_and_reply(self) -> None:
        self.assertIn("unsigned svc9004_acks;", self.src)
        self.assertIn("unsigned svc9004_replies;", self.src)
        self.assertIn("s->svc9004_acks++;", self.src)
        self.assertIn("s->svc9004_replies++;", self.src)
        self.assertIn("replied svc 0x90040193 pid 0x403d", self.src)

    def test_no_svc9284_identifier_in_the_new_block(self) -> None:
        self.assertNotIn("A6700_CP_SVC9284", self.matcher + self.builder)
        self.assertNotIn("svc9284", self.matcher + self.builder)


if __name__ == "__main__":
    unittest.main()
