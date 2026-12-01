"""Source-level checks for the E9292 ADF rows ST5/ST6/ST7 (E9298, opt-in per row).

Same pattern as tests/test_a6700_cp_adf_status.py: the machine source is read
(no QEMU process, firmware or camera input), and the matcher predicate is
transcribed field for field and exercised on the decoded bytes:

  * ST5 0x0429 len 10 and ST6 0x0500 len 10 are send-only: the LOW send-ack
    only, no reply, no completion counter;
  * ST7 0x0147 len 680 is a status-only wait: the LOW send-ack and the
    12-byte status-0 reply to src; raw[9] (the AP table byte) is not pinned;
  * each row is behind its own property (cp-adf-st5, cp-adf-st6, cp-adf-st7),
    which requires cp-adf-status-reply=on; a disabled row is "no match", so
    its body keeps the verdict of the pipeline behind the gate;
  * the malformed-variant tripwire of the three rows is gated by the same
    per-row flags.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

ADF_QID = 0x92840747
ST7_LEN = 0x2A8

# E9292 section 3.1: the observed ST5 body (idx 22, run-cp-adfstatus-011a1).
ST5 = bytes([0x0D, 0x20, 0x29, 0x04, 0x0A, 0x00, 0x01, 0x80, 0x00, 0x00])
# E9292 section 3.2: the observed ST6 body (idx 23), raw[8] = 0x01.
ST6 = bytes([0x0D, 0x20, 0x00, 0x05, 0x0A, 0x00, 0x01, 0x80, 0x01, 0x00])
# E9292 section 3.3: the first 12 bytes of the observed ST7 body (idx 24).
# raw[9] = 0x01 is the AP table byte and is deliberately not pinned.
ST7_HEAD = bytes([0x0D, 0x20, 0x47, 0x01, 0xA8, 0x02, 0x01, 0x80,
                  0x01, 0x01, 0x00, 0x02])


def _row567(raw: bytes, length: int, dst: int = ADF_QID) -> int:
    """The E9292 clauses of a6700_cp_adf_status_row(), transcribed.

    Returns 4 (ST5), 5 (ST6), 6 (ST7) or -1.  ``raw`` holds min(len, 32)
    payload bytes in the C struct, so the caller passes at least 12 bytes
    for ST7 and 10 for ST5/ST6.
    """
    if dst != ADF_QID:
        return -1
    w0 = int.from_bytes(raw[0:4], "little") if len(raw) >= 4 else -1
    w1 = int.from_bytes(raw[4:8], "little") if len(raw) >= 8 else -1
    if length == 10 and len(raw) >= 10:
        if w0 == 0x0429200D and w1 == 0x8001000A and raw[8] == 0x00 and \
                raw[9] == 0x00:
            return 4
        if w0 == 0x0500200D and w1 == 0x8001000A and raw[8] in (0x00, 0x01) \
                and raw[9] == 0x00:
            return 5
        return -1
    if length == ST7_LEN and len(raw) >= 12:
        if w0 == 0x0147200D and w1 == 0x800102A8 and raw[8] == 0x01 and \
                raw[10] == 0x00 and raw[11] == 0x02:
            return 6
    return -1


def _enabled(row: int, st5: bool, st6: bool, st7: bool) -> bool:
    """The a6700_cp_adf_st567_enabled() switch, transcribed."""
    return {4: st5, 5: st6, 6: st7}.get(row, True)


class St567MatcherTests(unittest.TestCase):
    def test_live_bodies_match_their_rows(self) -> None:
        self.assertEqual(_row567(ST5, 10), 4)
        self.assertEqual(_row567(ST6, 10), 5)
        self.assertEqual(_row567(ST7_HEAD, ST7_LEN), 6)

    def test_st6_accepts_both_code_values(self) -> None:
        zero = bytearray(ST6)
        zero[8] = 0x00
        self.assertEqual(_row567(bytes(zero), 10), 5)
        self.assertEqual(_row567(ST6, 10), 5)

    def test_st5_raw8_must_be_zero(self) -> None:
        bad = bytearray(ST5)
        bad[8] = 0x01
        self.assertEqual(_row567(bytes(bad), 10), -1)

    def test_st6_raw8_above_one_is_a_tripwire_not_a_match(self) -> None:
        bad = bytearray(ST6)
        bad[8] = 0x02
        self.assertEqual(_row567(bytes(bad), 10), -1)

    def test_st5_and_st6_raw9_must_be_zero(self) -> None:
        for body in (ST5, ST6):
            bad = bytearray(body)
            bad[9] = 0x01
            self.assertEqual(_row567(bytes(bad), 10), -1)

    def test_st7_raw8_raw10_raw11_are_pinned(self) -> None:
        for index, value in ((8, 0x00), (8, 0x02), (10, 0x01), (11, 0x0E)):
            bad = bytearray(ST7_HEAD)
            bad[index] = value
            self.assertEqual(_row567(bytes(bad), ST7_LEN), -1, (index, value))

    def test_st7_raw9_is_not_pinned(self) -> None:
        for value in (0x00, 0x01, 0x05):
            body = bytearray(ST7_HEAD)
            body[9] = value
            self.assertEqual(_row567(bytes(body), ST7_LEN), 6, value)

    def test_st7_needs_twelve_bytes_of_raw(self) -> None:
        self.assertEqual(_row567(ST7_HEAD[:11], ST7_LEN), -1)

    def test_wrong_length_or_destination_never_matches(self) -> None:
        self.assertEqual(_row567(ST5, 14), -1)
        self.assertEqual(_row567(ST7_HEAD, 40), -1)
        self.assertEqual(_row567(ST5, 10, dst=0x92840746), -1)
        self.assertEqual(_row567(ST7_HEAD, ST7_LEN, dst=0x92840746), -1)


class St567SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_SEQ_HDMI_QID:",
                         "        default:")
        cls.matcher = _body(cls.src, "static int a6700_cp_adf_status_row(")

    def test_constants_and_table_rows(self) -> None:
        self.assertRegex(self.src, r"#define A6700_CP_ADF_STATUS_ST7_LEN\s+0x2a8U")
        self.assertRegex(self.src, r"#define A6700_CP_ADF_STATUS_ST7_RAW_MIN\s+12U")
        start = self.src.index("static const A6700CpAdfStatusRow")
        table = self.src[start:self.src.index("\n};", start)]
        for name, cmd, replies, bound in (
            ("ST5", "0x0429", "false", "ADF status 0x0429: bounded at 8 acks"),
            ("ST6", "0x0500", "false", "ADF status 0x0500: bounded at 8 acks"),
            ("ST7", "0x0147", "true", "ADF status 0x0147: bounded at 8 replies"),
        ):
            pos = table.index(f'.name = "{name}"')
            entry = table[pos:table.index("},", pos)]
            self.assertIn(f".cmd = {cmd}", entry, name)
            self.assertIn(f".replies = {replies}", entry, name)
            self.assertIn(bound, entry, name)
        pos = table.index('.name = "ST7"')
        self.assertIn(".len = A6700_CP_ADF_STATUS_ST7_LEN",
                      table[pos:table.index("},", pos)])
        pos = table.index('.name = "ST5"')
        self.assertIn(".len = 10", table[pos:table.index("},", pos)])

    def test_matcher_clauses_are_exact(self) -> None:
        for check in (
            "r->w[0] == 0x0429200DU",
            "r->w[0] == 0x0500200DU",
            "r->w[0] == 0x0147200DU",
            "r->w[1] == 0x800102A8U",
            "r->raw[8] == 0x00U &&",
            "(r->raw[8] == 0x00U || r->raw[8] == 0x01U)",
            "r->raw[8] == 0x01U &&\n        r->raw[10] == 0x00U &&\n"
            "        r->raw[11] == 0x02U",
            "return 4;",
            "return 5;",
            "return 6;",
        ):
            self.assertIn(check, self.matcher, check)

    def test_each_row_is_gated_by_its_own_flag(self) -> None:
        switch = _body(self.src, "static bool a6700_cp_adf_st567_enabled(")
        for row, flag in ((4, "s->adf_st5"), (5, "s->adf_st6"),
                          (6, "s->adf_st7")):
            self.assertIn(f"case {row}:\n        return {flag};", switch)
        self.assertIn("default:\n        return true;", switch)
        # The gate turns a disabled row into "no match" before the act is chosen.
        self.assertIn("if (row >= 0 && !a6700_cp_adf_st567_enabled(s, row)) {\n"
                      "                    row = -1;", self.case)

    def test_family_tripwire_is_flag_gated_and_separate(self) -> None:
        family = _body(self.src, "static bool a6700_cp_adf_st567_family(")
        self.assertIn("s->adf_st5 && (r->w[0] >> 16) == 0x0429U", family)
        self.assertIn("s->adf_st6 && (r->w[0] >> 16) == 0x0500U", family)
        self.assertIn("s->adf_st7 && r->len == A6700_CP_ADF_STATUS_ST7_LEN",
                      family)
        # The existing family predicate keeps its own text and clauses.
        legacy = _body(self.src, "static bool a6700_cp_adf_status_family(")
        self.assertNotIn("0x0429", legacy)
        self.assertNotIn("0x0500", legacy)
        self.assertNotIn("0x0147", legacy)
        gate = self.case.index("if (s->adf_status_reply && s->stage >= 3 &&")
        region = self.case[gate:self.case.index(
            "if (s->seq_reply && s->stage >= 3) {")]
        self.assertIn("if (a6700_cp_adf_st567_family(s, r)) {", region)
        self.assertLess(region.index("if (a6700_cp_adf_status_family(r)) {"),
                        region.index("if (a6700_cp_adf_st567_family(s, r)) {"))
        malformed = region[region.index("if (a6700_cp_adf_st567_family(s, r)) {"):]
        self.assertNotIn("return A6700_CP_ACT_ADF_STATUS", malformed)

    def test_properties_are_registered_default_off_and_require_status_reply(self) -> None:
        for prop, getter, setter in (
            ("cp-adf-st5", "sony_a6700_get_cp_adf_st5", "sony_a6700_set_cp_adf_st5"),
            ("cp-adf-st6", "sony_a6700_get_cp_adf_st6", "sony_a6700_set_cp_adf_st6"),
            ("cp-adf-st7", "sony_a6700_get_cp_adf_st7", "sony_a6700_set_cp_adf_st7"),
        ):
            self.assertRegex(
                self.src,
                rf'object_class_property_add_bool\(oc, "{prop}",\s*{getter},\s*'
                rf"{setter}\);")
            self.assertIn(f'object_class_property_set_description(oc, "{prop}"',
                          self.src)
        for field in ("bool cp_adf_st5;", "bool cp_adf_st6;", "bool cp_adf_st7;",
                      "bool adf_st5;", "bool adf_st6;", "bool adf_st7;"):
            self.assertIn(field, self.src)
        self.assertIn("cp->adf_st5 = ms->cp_adf_st5;", self.src)
        self.assertIn("cp->adf_st6 = ms->cp_adf_st6;", self.src)
        self.assertIn("cp->adf_st7 = ms->cp_adf_st7;", self.src)
        self.assertIn("(ms->cp_adf_st5 || ms->cp_adf_st6 || ms->cp_adf_st7) &&\n"
                      "        !ms->cp_adf_status_reply", self.src)

    def test_publisher_acts_are_the_shared_ones(self) -> None:
        # ST5/ST6 reuse the send-ack act; ST7 reuses the ack + reply act.
        self.assertEqual(self.case.count("A6700_CP_ACT_ADF_STATUS_ACK"), 1)
        self.assertIn("a6700_cp_adf_status_rows[row].replies", self.case)
        self.assertNotIn("A6700_CP_ACT_ADF_ST5", self.src)
        self.assertNotIn("A6700_CP_ACT_ADF_ST7", self.src)

    def test_counters_are_seven_wide(self) -> None:
        self.assertIn("unsigned adf_status_acks[7];", self.src)
        self.assertIn("s->adf_status_acks[6]", self.src)


if __name__ == "__main__":
    unittest.main()
