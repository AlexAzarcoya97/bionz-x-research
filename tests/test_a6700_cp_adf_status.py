"""Source-level checks for the opt-in a6700 ``cp-adf-status-reply`` property (E9273, E9276).

Same pattern as tests/test_a6700_cp_img_ack.py: the machine source is read
(no QEMU process, firmware or camera input) and the parts a regression would
silently change are pinned:

  * the property is a boolean, default off, stage 3 only, and hard-errors
    without cp-peer;
  * the four 0x92840747 rows ST1 (0x0159, len 10), ST2 (0x013d, len 10),
    ST3 (0x014c, len 40) and ST4 (0x011a, len 14, E9276) are matched by exact
    bytes and nothing else;
  * ST1 is ack-only: the act is not in the need_msg list, publishes nothing
    and has no reply builder; ST2..ST4 get the LOW send-ack first and then a
    12-byte reply whose only written word is the status at +0x08;
  * dedupe is the single head-index advance, never the request bytes: three
    byte-identical 0x014c requests are three separate heads;
  * the per-row bound trips visibly, and any other 0x92840747 shape is a named
    cp-adf-status tripwire with no ack (the 0x011a EVF layout included);
  * with the flag off (or the stage below 3) the rows keep the unchanged
    cp-seq / generic verdict.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

ADF_QID = 0x92840747

# E9273 sections 5-7: the three live rows, in ring order as observed.
ST1 = bytes.fromhex("0d2059010a0001800700")
ST2 = bytes.fromhex("0d203d010a0001800001")
ST3 = bytes.fromhex(
    "0d204c0128000180" "0701010000000000" "8002e001" "00000000"
    "0000000000000000" "0000000000000000")
# E9276 section 8.2: the LCD / LCD-dim 0x011a row.  Bytes taken from the
# live receipt run-cp-adfstatus2 (model.log:550), code byte raw[12] = 0x06.
ST4 = bytes.fromhex("0d201a010e000180" "010e000e" "0600")
# E9276 section 8.3: the EVF layout (FUN_035b0110), a named tripwire only.
ST4_EVF = bytes.fromhex("0d201a010e000180" "020e0a0e" "0000")
# E9276 section 5.1: the reachable code bytes of the two LCD senders.
ST4_CODES = (0x01, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0E)

# E9273 section 10.2 / E9276 section 8.1: (name, len, replies, w0, w1), table order.
ROWS = (
    ("ST1", 10, False, 0x0159200D, 0x8001000A),
    ("ST2", 10, True, 0x013D200D, 0x8001000A),
    ("ST3", 40, True, 0x014C200D, 0x80010028),
    ("ST4", 14, True, 0x011A200D, 0x8001000E),
)


def _row(raw: bytes, dst: int = ADF_QID) -> int:
    """The a6700_cp_adf_status_row() predicate, transcribed field for field.

    Returns the row index or -1.  The source pins below keep the C copy and
    this transcription from drifting.  ``raw`` may be longer than the
    descriptor if the caller wants to prove the 32-byte match window; the
    descriptor length is the pinned row length.
    """
    if dst != ADF_QID:
        return -1
    n = len(raw)
    if n == 10:
        w0 = int.from_bytes(raw[0:4], "little")
        w1 = int.from_bytes(raw[4:8], "little")
        if w0 == 0x0159200D and w1 == 0x8001000A and raw[8] == 0x07 and \
                raw[9] == 0x00:
            return 0
        if w0 == 0x013D200D and w1 == 0x8001000A and raw[8] == 0x00 and \
                raw[9] == 0x01:
            return 1
        return -1
    if n == 14:
        w0 = int.from_bytes(raw[0:4], "little")
        w1 = int.from_bytes(raw[4:8], "little")
        if (w0 == 0x011A200D and w1 == 0x8001000E and raw[8] == 0x01 and
                raw[9] == 0x0E and raw[10] == 0x00 and raw[11] == 0x0E and
                raw[12] in ST4_CODES and raw[13] == 0x00):
            return 3
        return -1
    if n == 40:
        if len(raw) < 32:
            return -1
        w0 = int.from_bytes(raw[0:4], "little")
        w1 = int.from_bytes(raw[4:8], "little")
        if (w0 == 0x014C200D and w1 == 0x80010028 and raw[8] == 0x07 and
                raw[9] == 0x01 and raw[10] == 0x01 and
                not any(raw[0x0B:0x10]) and
                raw[0x10:0x14] == bytes.fromhex("8002e001") and
                not any(raw[0x14:0x20])):
            return 2
    return -1


class CpAdfStatusPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.init = _body(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_property_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-adf-status-reply\",\s*"
            r"sony_a6700_get_cp_adf_status_reply,\s*"
            r"sony_a6700_set_cp_adf_status_reply\);")
        self.assertIn("s->cp_adf_status_reply = value",
                      _body(self.src,
                            "static void sony_a6700_set_cp_adf_status_reply("))
        self.assertIn("return s->cp_adf_status_reply;",
                      _body(self.src,
                            "static bool sony_a6700_get_cp_adf_status_reply("))
        self.assertIn("bool cp_adf_status_reply;", self.src)
        # Default off: instance_init does not touch the flag.
        self.assertNotIn("cp_adf_status_reply", _body(
            self.src, "static void sony_a6700_instance_init(Object *obj)"))

    def test_requires_cp_peer_like_every_reply(self) -> None:
        guard = re.search(
            r"if \(ms->cp_adf_status_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-adf-status-reply requires cp-peer=on",
            self.init)
        self.assertIsNotNone(guard)
        self.assertIn("exit(1);", self.init[guard.start():guard.start() + 600])
        # Checked before the ring shadow is allocated and snapshots blocked.
        self.assertLess(guard.start(), self.init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        self.assertIn("cp->adf_status_reply = ms->cp_adf_status_reply;",
                      self.init)
        self.assertIn("cp->adf_status_reply && cp->stage < 3", self.init)
        self.assertLess(self.init.index("cp->adf_status_reply && cp->stage < 3"),
                        self.init.index("migrate_add_blocker"))
        note = self.init[self.init.index(
            "cp->adf_status_reply && cp->stage < 3"):]
        note = note[:note.index("\n                }")]
        self.assertIn("replies stay disabled", note)
        # The stage note names the 0x011a row with the other three (E9276).
        self.assertIn("0x0159/0x013d/0x014c/0x011a", note)

    def test_property_description_names_the_exact_shape(self) -> None:
        desc = self.src[self.src.index('object_class_property_set_description('
                                       'oc, "cp-adf-status-reply"'):
                        self.src.index('object_class_property_add_bool('
                                       'oc, "cp-dmatx"')]
        for token in ("0x92840747", "ST1", "0x0159", "ST2", "0x013d", "ST3",
                      "0x014c", "ST4", "0x011a", "len 14", "send-only",
                      "status-only", "12-byte reply", "+0x08 = 0", "mapper A",
                      "8 acks per row", "head-index advance", "tripwire",
                      "cp-peer=on", "stage 3 only", "default: off"):
            self.assertIn(token, desc)

    def test_gate_sits_after_the_other_adf_gates_and_before_seq(self) -> None:
        classify = _body(self.src, "static A6700CpAct a6700_cp_classify(")
        case = _case(classify, "case A6700_CP_SEQ_HDMI_QID:",
                     "        default:")
        gate = case.index("if (s->adf_status_reply && s->stage >= 3 &&")
        self.assertLess(case.index("if (s->adf016a_reply"), gate)
        self.assertLess(case.index("if (s->adf_async"), gate)
        self.assertLess(gate, case.index("if (s->seq_reply && s->stage >= 3) {"))
        # 0x92840747 only: the HDMI destination is untouched by this property.
        self.assertIn("r->dst == A6700_CP_ADF_QID", case[gate:gate + 120])


class CpAdfStatusMatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.matcher = _body(cls.src, "static int a6700_cp_adf_status_row(")

    def test_constants_match_the_decoded_contract(self) -> None:
        for name, value in (
            ("A6700_CP_ADF_STATUS_BOUND", "8U"),
            ("A6700_CP_ADF_STATUS_REPLY_LEN", "12U"),
            ("A6700_CP_ADF_STATUS_STATUS", "0U"),
            ("A6700_CP_ADF_STATUS_NROWS", "7U"),
            ("A6700_CP_ADF_STATUS_ST3_LEN", "40U"),
            ("A6700_CP_ADF_STATUS_ST4_LEN", "14U"),
            ("A6700_CP_ADF_STATUS_ST7_LEN", "0x2a8U"),
            ("A6700_CP_ADF_STATUS_ST7_RAW_MIN", "12U"),
            ("A6700_CP_ADF_STATUS_RAW_MAX", "32U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")

    def test_table_has_the_four_exact_rows_in_order(self) -> None:
        start = self.src.index("static const A6700CpAdfStatusRow")
        table = self.src[start:self.src.index("\n};", start)]
        # E9298: seven rows; ST1..ST4 are pinned here, ST5..ST7 in
        # tests/test_a6700_cp_adf_st567.py.
        self.assertEqual(len(re.findall(r"\.name = ", table)), 7)
        pos = -1
        for name, length, replies, cmd, w1 in ROWS:
            nxt = table.index(f'.name = "{name}"', pos + 1)
            self.assertLess(pos, nxt, name)
            pos = nxt
            entry = table[nxt:table.index("},", nxt)]
            self.assertIn(f".cmd = 0x{cmd >> 16:04x}", entry, name)
            if name == "ST3":
                self.assertIn(".len = A6700_CP_ADF_STATUS_ST3_LEN", entry)
            else:
                self.assertIn(f".len = {length}", entry, name)
            self.assertIn(f".replies = {'true' if replies else 'false'}",
                          entry, name)
            self.assertIn(".bound_why", entry, name)
        # E9298: ST1, ST5, ST6 ack-only; ST2, ST3, ST4, ST7 reply rows.
        self.assertEqual(table.count(".replies = true"), 4)
        self.assertEqual(table.count(".replies = false"), 3)

    def test_each_matcher_field_is_pinned(self) -> None:
        for check in (
            "r->dst != A6700_CP_ADF_QID",
            "r->len == 10",
            "r->rawlen >= 10",
            "r->w[0] == 0x0159200DU",
            "r->w[1] == 0x8001000AU",
            "r->raw[8] == 0x07U",
            "r->raw[9] == 0x00U",
            "r->w[0] == 0x013D200DU",
            "r->raw[9] == 0x01U",
            "r->len == A6700_CP_ADF_STATUS_ST3_LEN",
            "r->rawlen >= A6700_CP_ADF_STATUS_RAW_MAX",
            "r->w[0] == 0x014C200DU",
            "r->w[1] == 0x80010028U",
            "r->raw[10] == 0x01U",
            "for (b = 0x0b; b < 0x10; b++)",
            "for (b = 0x14; b < A6700_CP_ADF_STATUS_RAW_MAX; b++)",
            # ST4 (E9276 section 8.2): every field, one check per byte.
            "r->len == A6700_CP_ADF_STATUS_ST4_LEN",
            "r->rawlen >= A6700_CP_ADF_STATUS_ST4_LEN",
            "r->w[0] == 0x011A200DU",
            "r->w[1] == 0x8001000EU",
            "r->raw[8] == 0x01U",
            "r->raw[9] == 0x0eU",
            "r->raw[10] == 0x00U",
            "r->raw[11] == 0x0eU",
            "r->raw[12] == 0x01U",
            "r->raw[12] == 0x0eU",
            "r->raw[13] == 0x00U",
            "return 3;",
        ):
            self.assertIn(check, self.matcher)
        # No masks instead of compares, no AP DRAM re-read, no state.
        self.assertNotRegex(self.matcher, r"r->w\[\d\]\s*&")
        self.assertNotIn("a6700_cp_read", self.matcher)
        self.assertIn("const A6700CpReq *r", self.matcher)
        # The 40-byte tail outside the 32-byte window is never read.
        self.assertNotIn("r->raw[0x20]", self.matcher)

    def test_live_rows_match_and_near_misses_do_not(self) -> None:
        self.assertEqual(_row(ST1), 0)
        self.assertEqual(_row(ST2), 1)
        self.assertEqual(_row(ST3), 2)
        self.assertEqual(_row(ST4), 3)
        # Every 10-byte row is reachable from its own exact bytes only.
        for off in range(10):
            for base in (ST1, ST2):
                bad = bytearray(base)
                bad[off] ^= 0x01
                self.assertEqual(_row(bytes(bad)), -1, (base is ST1, hex(off)))
        # The whole 32-byte match window of ST3 is exact.
        for off in range(32):
            bad = bytearray(ST3)
            bad[off] ^= 0x01
            self.assertEqual(_row(bytes(bad)), -1, hex(off))
        # ST4: every byte except the code byte raw[12] is exact (flipped bit).
        for off in range(14):
            if off == 12:
                continue
            bad = bytearray(ST4)
            bad[off] ^= 0x01
            self.assertEqual(_row(bytes(bad)), -1, hex(off))
        # ST4 code byte: exactly the seven reachable codes match, all 256 values.
        for code in range(256):
            body = bytearray(ST4)
            body[12] = code
            expect = 3 if code in ST4_CODES else -1
            self.assertEqual(_row(bytes(body)), expect, hex(code))
        # The EVF layout (raw[8] == 0x02) is not ST4, for any of its codes.
        self.assertEqual(_row(ST4_EVF), -1)
        for code in (0x00, 0x02, 0x04, 0x06, 0x08, 0x0A):
            body = bytearray(ST4_EVF)
            body[10] = code
            self.assertEqual(_row(bytes(body)), -1, hex(code))
        # Two identical ST3 requests are two separate matches (no byte dedupe
        # in the predicate): the caller emits sel 2 and sel 4 with this body.
        self.assertEqual(_row(bytes(ST3)), _row(bytes(ST3)))
        # Lengths, destination and the header words are exact.
        for bad in (ST1[:9], ST1 + b"\x00", ST3[:39], ST3 + b"\x00",
                    ST3[:31], ST4[:13], ST4 + b"\x00"):
            self.assertEqual(_row(bad), -1, len(bad))
        self.assertEqual(_row(ST1, dst=0x909A015A), -1)
        self.assertEqual(_row(ST1, dst=0x92840748), -1)
        self.assertEqual(_row(ST4, dst=0x92840748), -1)
        # Another 0x014c sender's body (case 1/2 style values) is not ST3.
        other = bytearray(ST3)
        other[8] = 0x01
        self.assertEqual(_row(bytes(other)), -1)

    def test_contract_comment_pins_the_source(self) -> None:
        comment = self.src[
            self.src.index("cp-adf-status-reply=on (E9273 sections 9 and 10)"):
            self.src.index("#define A6700_CP_ADF_STATUS_BOUND")]
        for token in (
                "E9273", "E9274", "E9276", "send_no_wait_i", "send_and_wait_cmp_i",
                "FUN_035b8c9c", "mapper A", "0x0159", "0x013d", "0x014c",
                "0x011a", "byte-identical", "head-index advance", "Stage 3 only"):
            self.assertIn(token, comment)


class CpAdfStatusReplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_two_acts_one_ack_only_one_with_a_reply(self) -> None:
        self.assertIn("A6700_CP_ACT_ADF_STATUS,    /* consume + ack + CP->AP "
                      "12-byte status */", self.src)
        self.assertIn("A6700_CP_ACT_ADF_STATUS_ACK,/* consume + ack only "
                      "(send-only row ST1) */", self.src)
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertIn("A6700_CP_ACT_ADF_STATUS", need)
        # ST1 must not reserve a message buffer for a reply that never comes.
        self.assertNotIn("A6700_CP_ACT_ADF_STATUS_ACK", need)

    def test_reply_layout_is_the_single_status_word(self) -> None:
        builder = _body(self.src,
                        "static void a6700_cp_adf_status_build_reply(")
        self.assertEqual(builder.count("memset(out, 0"), 1)
        self.assertEqual(builder.count("stl_le_p(out + 0x08,"), 1)
        self.assertIn("A6700_CP_ADF_STATUS_STATUS", builder)
        self.assertNotIn("stw_le_p", builder)
        self.assertNotIn("memcpy", builder)
        # The reply length is the 12 bytes both waiters read (outlen 0xc).
        branch = self.page[self.page.index("act == A6700_CP_ACT_ADF_STATUS) {"):
                           ]
        branch = branch[:branch.index("} else if (act ==")]
        self.assertIn("m->len = A6700_CP_ADF_STATUS_REPLY_LEN;", branch)
        self.assertIn("m->src = A6700_CP_ADF_QID;", branch)
        # m->dst stays r.src (the sender's one-shot scoped qid).
        self.assertNotIn("m->dst =", branch)
        self.assertIn("a6700_cp_adf_status_build_reply(m->data);", branch)

    def test_ack_precedes_the_counter_and_the_reply(self) -> None:
        ack_write = self.page.index("stl_le_p(ack + 0x14, 0);")
        ack_log = self.page.index("peer ack ch %u mode %u")
        row_log = self.page.index("adf-status ack %s (cmd 0x%04x")
        counter = self.page.index("s->adf_status_acks[r.adf_status_row]++;")
        reply = self.page.index("replied ADF status 0x%04x")
        head = self.page.index("p->cp_head_hi = (head + 1) % A6700_CP_RING_N;")
        # ack -> counter -> per-row receipt -> reply -> head advance.
        self.assertLess(ack_write, ack_log)
        self.assertLess(ack_log, counter)
        self.assertLess(counter, row_log)
        self.assertLess(row_log, reply)
        self.assertLess(reply, head)
        # One consumed descriptor advances the head exactly once.
        self.assertEqual(
            self.page.count("p->cp_head_hi = (head + 1) % A6700_CP_RING_N;"), 1)

    def test_dedupe_is_the_head_advance_not_the_bytes(self) -> None:
        # No byte comparison, hash or stored copy of the request body gates the
        # act: the single head-index advance per consumed descriptor is the
        # dedupe, so three identical 0x014c requests are three heads.
        classify_case = _case(_body(self.src, "static A6700CpAct "
                                             "a6700_cp_classify("),
                              "case A6700_CP_SEQ_HDMI_QID:", "        default:")
        gate_region = classify_case[classify_case.index(
            "if (s->adf_status_reply"):classify_case.index(
            "if (s->seq_reply && s->stage >= 3) {")]
        for token in ("memcmp", "g_str_hash", "crc32", "raw_sig",
                      "seen_adf_status_bytes"):
            self.assertNotIn(token, self.page[
                self.page.index("if (act == A6700_CP_ACT_ADF_STATUS ||"):])
            self.assertNotIn(token, gate_region)
        self.assertEqual(self.page.count("s->adf_status_acks["
                                         "r.adf_status_row]++;"), 1)
        self.assertEqual(self.page.count("s->adf_status_replies++;"), 1)
        # The reply counter advances only after the shared publisher wrote the
        # descriptor and the tail.
        publish = self.page.index("p->cp_tail_hi = new_tail;")
        self.assertLess(publish, self.page.index("s->adf_status_replies++;"))

    def test_counter_and_heartbeat_suffix(self) -> None:
        self.assertIn("unsigned adf_status_acks[7];", self.src)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->adf_status_reply) {")
        self.assertLess(guard, tick.index('" adf-status acks "'))
        # Seven per-row fields (ST1..ST7), in row order, then the replies and trips.
        self.assertIn('"%u/%u/%u/%u/%u/%u/%u replies %u trips %u"', tick)
        for field in ("s->adf_status_acks[0]", "s->adf_status_acks[1]",
                      "s->adf_status_acks[2]", "s->adf_status_acks[3]",
                      "s->adf_status_acks[4]", "s->adf_status_acks[5]",
                      "s->adf_status_acks[6]",
                      "s->adf_status_replies", "s->adf_status_trips"):
            self.assertIn(field, tick)


class CpAdfStatusTripwireTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_SEQ_HDMI_QID:",
                         "        default:")

    def test_unknown_shape_is_a_named_tripwire(self) -> None:
        gate = self.case.index("if (s->adf_status_reply && s->stage >= 3 &&")
        family = self.case[gate:self.case.index(
            "if (s->seq_reply && s->stage >= 3) {")]
        self.assertIn("if (a6700_cp_adf_status_family(r)) {", family)
        self.assertIn("r->adf_status_tripwire = true;", family)
        self.assertIn("is not the exact status", family)
        self.assertIn("break;", family)
        # A malformed row never returns the act.
        malformed = family[family.index("if (a6700_cp_adf_status_family(r)) {"):]
        self.assertNotIn("return A6700_CP_ACT_ADF_STATUS", malformed)

    def test_other_commands_fall_through_to_their_own_pipeline(self) -> None:
        # run-cp-adfstatus1: the 0x032f adf_set_hdmi_format row can still be
        # the head with this property on.  Only this property's own commands
        # are its tripwire; everything else keeps the verdict below.
        family = _body(self.src, "static bool a6700_cp_adf_status_family(")
        self.assertIn("(r->w[0] >> 16) == 0x0159U", family)
        self.assertIn("(r->w[0] >> 16) == 0x013dU", family)
        self.assertIn("(r->w[0] >> 16) == 0x014cU", family)
        # E9276: 0x011a is this property's own command at its own length (14).
        self.assertIn("A6700_CP_ADF_STATUS_ST4_LEN", family)
        self.assertIn("(r->w[0] >> 16) == 0x011aU", family)
        self.assertNotIn("0x032f", family)
        # The family test is gated on the exact 0x92840747 destination.
        self.assertIn("r->dst != A6700_CP_ADF_QID", family)

    def test_src_zero_trips_only_the_reply_rows(self) -> None:
        branch = self.case[self.case.index(
            "if (a6700_cp_adf_status_rows[row].replies &&"):]
        branch = branch[:branch.index("if (s->adf_status_acks[row] >=")]
        self.assertIn("r->adf_status_tripwire = true;", branch)
        self.assertIn("publish the 12-byte reply", branch)
        self.assertIn("break;", branch)
        # ST1 is send-only: its scoped id is always stamped, so the code keeps
        # the src check on the reply rows only (E9273 10.4).
        self.assertIn(".replies = false", self.src)

    def test_per_row_bound_trips_before_the_ack(self) -> None:
        bound = self.case.index("if (s->adf_status_acks[row] >=")
        self.assertIn("A6700_CP_ADF_STATUS_BOUND) {",
                      self.case[bound:bound + 120])
        ret = self.case.index("return a6700_cp_adf_status_rows[row].replies")
        self.assertLess(bound, ret)
        seg = self.case[bound:ret]
        self.assertIn("r->adf_status_tripwire = true;", seg)
        self.assertIn("a6700_cp_adf_status_rows[row].bound_why", seg)
        self.assertIn("break;", seg)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-adf-status TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("s->adf_status_why_seen[w] == r.why", self.page)
        self.assertIn("no ack, no reply", self.page)
        self.assertIn("request stays queued", self.page)
        self.assertIn("s->adf_status_trips", self.page)

    def test_scan_line_is_flag_gated_and_honest(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_ADF_QID && !s->seen_adf_status", scan)
        self.assertIn("s->adf_status_reply", scan)
        # Descriptor signature only, so a len-10 row of another command is not
        # mislabelled a status row (the E9267 scan-line lesson).
        self.assertIn("ADF status request (dst 0x92840747, len ", scan)
        self.assertIn("cp-adf-status-reply=on", scan)


class CpAdfStatusFlagOffTests(unittest.TestCase):
    """With the flag off the rows keep today's cp-seq / generic verdict."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_SEQ_HDMI_QID:",
                         "        default:")

    def test_flag_off_falls_through_to_the_unchanged_seq_gate(self) -> None:
        gate = self.case.index("if (s->adf_status_reply && s->stage >= 3 &&")
        after = self.case[gate:]
        self.assertLess(gate, self.case.index(
            "if (s->seq_reply && s->stage >= 3) {"))
        # The flag-off path is the pre-existing seq gate plus the unchanged
        # dmm-gated ADF handling behind it.
        self.assertIn("return a6700_cp_seq_shape(s, r);", after)
        self.assertIn("if (!s->dmm_reply) {", after)
        self.assertIn('r->why = "ADF 0x92840747 (voice guidance playback not '
                      'modelled)";', after)
        # The new gate owns no unconditional refusal text of its own: only the
        # flag-on tripwires name cp-adf-status.
        gate_region = self.case[gate:self.case.index(
            "if (s->seq_reply && s->stage >= 3) {")]
        self.assertNotIn('r->why = "destination not in the allow-list";',
                         gate_region)

    def test_other_qids_still_keep_their_verdicts(self) -> None:
        self.assertEqual(self.classify.count("case A6700_CP_ADF_QID:"), 1)
        # The seq reply table still owns only its two decoded rows.
        start = self.src.index("static const A6700CpSeqRow a6700_cp_seq_rows[")
        table = self.src[start:self.src.index("\n};", start)]
        self.assertNotIn("0x0159", table)
        self.assertNotIn("0x013d", table)
        self.assertNotIn("0x014c", table)
        self.assertNotIn("0x011a", table)


if __name__ == "__main__":
    unittest.main()
