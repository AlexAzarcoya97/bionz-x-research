"""Source-level checks for the opt-in a6700 ``cp-img-set-ack`` property (E9270).

Same pattern as tests/test_a6700_cp_adf_async.py: the machine source is read
(no QEMU process, firmware or camera input) and the parts a regression would
silently change are pinned:

  * the property is a boolean, default off, stage 3 only, and hard-errors
    without cp-peer;
  * the send-only 12-byte 0x90030001 TYPE_PARAM_SET request is matched by four
    exact rows (IMG-0..IMG-3) and nothing else;
  * the action is the LOW send-ack alone: the act is not in the need_msg list,
    publishes nothing to 0x80020002 and has no reply builder;
  * the per-row counter increments after the ack write, and the head advances
    once per consumed descriptor after it (ack -> nothing);
  * the per-row bound trips visibly, and any other 0x90030001 shape is a named
    tripwire with no ack;
  * with the flag off (or the stage below 3) the request keeps the unchanged
    generic refusal of run-cp-adfasync2/model.log:501.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"

# E9270 section 1: the live request of run-cp-adfasync2 (model.log:501).
LIVE_REQUEST = bytes.fromhex("0500b8400000000000000000")

IMG_QID = 0x90030001
IMG_SRC = 0x80020002
IMG_TYPE = 0x0005

# E9270 section 8.2: (PID, w1, w2) per row, in table order.
ROWS = (
    ("IMG-0", 0x40B8, 0x00000000, 0x00000000),
    ("IMG-1", 0x40B8, 0x00000000, 0x00000001),
    ("IMG-2", 0x402A, 0x80000001, 0x00000001),
    ("IMG-3", 0x40AF, 0x00000000, 0x00000000),
)


def _row(raw: bytes, dst: int = IMG_QID, src: int = IMG_SRC) -> int:
    """The a6700_cp_img_set_row() predicate, transcribed field for field.

    Returns the row index or -1.  The source pins below keep the C copy and
    this transcription from drifting.
    """
    if dst != IMG_QID or src != IMG_SRC or len(raw) != 12:
        return -1
    w0 = int.from_bytes(raw[0:4], "little")
    w1 = int.from_bytes(raw[4:8], "little")
    w2 = int.from_bytes(raw[8:12], "little")
    if (w0 & 0xFFFF) != IMG_TYPE:
        return -1
    for i, (_, pid, want1, want2) in enumerate(ROWS):
        if (w0 >> 16) == pid and w1 == want1 and w2 == want2:
            return i
    return -1


class CpImgSetPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.init = _body(cls.src, "static void sony_a6700_init(MachineState *machine)")

    def test_property_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-img-set-ack\",\s*"
            r"sony_a6700_get_cp_img_set_ack,\s*"
            r"sony_a6700_set_cp_img_set_ack\);")
        self.assertIn("s->cp_img_set_ack = value",
                      _body(self.src,
                            "static void sony_a6700_set_cp_img_set_ack("))
        self.assertIn("return s->cp_img_set_ack;",
                      _body(self.src,
                            "static bool sony_a6700_get_cp_img_set_ack("))
        self.assertIn("bool cp_img_set_ack;", self.src)
        # Default off: instance_init does not touch the flag.
        self.assertNotIn("cp_img_set_ack", _body(
            self.src, "static void sony_a6700_instance_init(Object *obj)"))

    def test_requires_cp_peer_like_every_reply(self) -> None:
        guard = re.search(
            r"if \(ms->cp_img_set_ack && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-img-set-ack requires cp-peer=on", self.init)
        self.assertIsNotNone(guard)
        self.assertIn("exit(1);", self.init[guard.start():guard.start() + 500])
        # Checked before the ring shadow is allocated and snapshots blocked.
        self.assertLess(guard.start(), self.init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        self.assertIn("cp->img_set_ack = ms->cp_img_set_ack;", self.init)
        self.assertIn("cp->img_set_ack && cp->stage < 3", self.init)
        self.assertLess(self.init.index("cp->img_set_ack && cp->stage < 3"),
                        self.init.index("migrate_add_blocker"))
        note = self.init[self.init.index("cp->img_set_ack && cp->stage < 3"):]
        note = note[:note.index("\n                }")]
        self.assertIn("0x90030001 acks stay disabled", note)

    def test_property_description_names_the_exact_shape(self) -> None:
        desc = self.src[self.src.index('object_class_property_set_description('
                                       'oc, "cp-img-set-ack"'):
                        self.src.index('object_class_property_add_bool('
                                       'oc, "cp-dmatx"')]
        for token in ("0x90030001", "0x80020002", "TYPE_PARAM_SET",
                      "IMG-0", "IMG-1", "IMG-2", "IMG-3", "ack",
                      "bounded at 8 acks per row", "tripwire",
                      "cp-peer=on", "stage 3 only", "default: off"):
            self.assertIn(token, desc)

    def test_case_is_before_default_and_stage_gated(self) -> None:
        case = _case(_body(self.src, "static A6700CpAct a6700_cp_classify("),
                     "case A6700_CP_IMG_SET_QID:", "        default:")
        # The flag-off / low-stage branch is the unchanged generic refusal.
        self.assertIn("if (!s->img_set_ack || s->stage < 3) {", case)
        self.assertIn('r->why = "destination not in the allow-list";', case)
        # The three-stage convention: only the flag gate returns an act.
        self.assertEqual(case.count("return A6700_CP_ACT_IMG_SET;"), 1)


class CpImgSetMatcherTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.matcher = _body(cls.src, "static int a6700_cp_img_set_row(")

    def test_constants_match_the_decoded_contract(self) -> None:
        for name, value in (
            ("A6700_CP_IMG_SET_QID", "0x90030001U"),
            ("A6700_CP_IMG_SET_SRC", "0x80020002U"),
            ("A6700_CP_IMG_SET_LEN", "12U"),
            ("A6700_CP_IMG_SET_TYPE", "0x0005U"),
            ("A6700_CP_IMG_SET_NROWS", "4U"),
            ("A6700_CP_IMG_SET_BOUND", "8U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")
        # The type word decodes to the observed live bytes.
        self.assertEqual((0x0005).to_bytes(2, "little").hex(), "0500")

    def test_table_has_the_four_exact_rows_in_order(self) -> None:
        start = self.src.index("static const A6700CpImgSetRow "
                               "a6700_cp_img_set_rows[")
        table = self.src[start:self.src.index("\n};", start)]
        self.assertEqual(len(re.findall(r"\.name = ", table)), 4)
        pos = -1
        for name, pid, w1, w2 in ROWS:
            nxt = table.index(f'.name = "{name}"', pos + 1)
            self.assertLess(pos, nxt, name)
            pos = nxt
            entry = table[nxt:table.index("},", nxt)]
            self.assertIn(f".pid = 0x{pid:04x}", entry, name)
            self.assertIn(f".w1 = 0x{w1:08X}U", entry, name)
            self.assertIn(f".w2 = 0x{w2:08X}U", entry, name)
            self.assertIn(".bound_why", entry, name)

    def test_each_matcher_field_is_pinned(self) -> None:
        for check in (
            "r->dst != A6700_CP_IMG_SET_QID",
            "r->len != A6700_CP_IMG_SET_LEN",
            "r->rawlen < A6700_CP_IMG_SET_LEN",
            "r->src != A6700_CP_IMG_SET_SRC",
            "(r->w[0] & 0xFFFFU) != A6700_CP_IMG_SET_TYPE",
            "(r->w[0] >> 16) == a6700_cp_img_set_rows[i].pid",
            "r->w[1] == a6700_cp_img_set_rows[i].w1",
            "r->w[2] == a6700_cp_img_set_rows[i].w2",
            "a6700_cp_img_set_rows[i].pid",
        ):
            self.assertIn(check, self.matcher)
        # len 12 covers the whole body, so no AP DRAM re-read is needed and no
        # field is masked instead of compared.
        self.assertNotIn("a6700_cp_read", self.matcher)
        self.assertNotRegex(self.matcher, r"r->w\[[12]\]\s*&")
        # src 0 can never match: the predicate demands the fixed inbox id.
        self.assertNotIn("src == 0", self.matcher)
        self.assertIn("r->src != A6700_CP_IMG_SET_SRC", self.matcher)

    def test_live_request_matches_and_near_misses_do_not(self) -> None:
        self.assertEqual(len(LIVE_REQUEST), 12)
        self.assertEqual(LIVE_REQUEST.hex(), "0500b8400000000000000000")
        self.assertEqual(_row(LIVE_REQUEST), 0)
        # Every row is reachable from its own exact bytes.
        for i, (_, pid, w1, w2) in enumerate(ROWS):
            body = ((IMG_TYPE | (pid << 16)).to_bytes(4, "little") +
                    w1.to_bytes(4, "little") + w2.to_bytes(4, "little"))
            self.assertEqual(_row(body), i, ROWS[i][0])
        # A single-byte mutation at any offset must reject, except 0x08 bit 0:
        # that is exactly the decoded IMG-1 row (same PID, w2 = 1).
        for off in range(12):
            bad = bytearray(LIVE_REQUEST)
            bad[off] ^= 0x01
            if off == 0x08:
                self.assertEqual(_row(bytes(bad)), 1)
            else:
                self.assertEqual(_row(bytes(bad)), -1, hex(off))
        # Type 6 (TYPE_PARAM_NOTIFY) is not a parameter set.
        notify = bytearray(LIVE_REQUEST)
        notify[0] = 0x06
        self.assertEqual(_row(bytes(notify)), -1)
        # IMG-2 with w2 = 0 is not IMG-2 and matches no other row.
        img2 = ((IMG_TYPE | (0x402A << 16)).to_bytes(4, "little") +
                0x80000001.to_bytes(4, "little") + (0).to_bytes(4, "little"))
        self.assertEqual(_row(img2), -1)
        # Length, destination and source are exact.
        self.assertEqual(_row(LIVE_REQUEST + b"\x00"), -1)
        self.assertEqual(_row(LIVE_REQUEST[:11]), -1)
        self.assertEqual(_row(LIVE_REQUEST, dst=0x90030002), -1)
        self.assertEqual(_row(LIVE_REQUEST, src=0x80020003), -1)
        self.assertEqual(_row(LIVE_REQUEST, src=0), -1)

    def test_contract_comment_pins_the_source(self) -> None:
        comment = self.src[
            self.src.index("cp-img-set-ack=on (E9270; contract section 8)"):
            self.src.index("#define A6700_CP_IMG_SET_QID")]
        for token in (
                "E9270", "E9267", "sequence_display_setup", "execute_infra_cmd_i",
                "0x40b8", "0x402a", "0x40af", "TYPE_PARAM_SET",
                "0x80020002", "no reply is invented", "ack -> nothing",
                "A6700_CP_IMG_SET_BOUND", "Stage 3 only"):
            self.assertIn(token, comment)


class CpImgSetAckOnlyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_action_is_the_ack_alone(self) -> None:
        # A dedicated ack-only act exists and is not in the need_msg list.
        self.assertIn("A6700_CP_ACT_IMG_SET,       /* consume + ack only "
                      "(send-only PID set) */", self.src)
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertNotIn("A6700_CP_ACT_IMG_SET", need)
        # No reply builder and no message fields for this act.
        self.assertNotIn("a6700_cp_img_set_build", self.page)
        self.assertNotIn("IMG_SET_REPLY_LEN", self.src)
        # The ack line names the class, so it cannot be read as a reply.
        self.assertIn('" (img-set: send-only PID set, ack only; CP-side store "',
                      self.page)

    def test_ack_precedes_the_counter_and_the_head(self) -> None:
        ack_write = self.page.index("stl_le_p(ack + 0x14, 0);")
        ack_log = self.page.index("peer ack ch %u mode %u")
        row_log = self.page.index("img-set ack %s (PID 0x%04x")
        counter = self.page.index("s->img_set_acks[r.img_set_row]++;")
        head = self.page.index("p->cp_head_hi = (head + 1) % A6700_CP_RING_N;")
        # ack -> counter -> per-row log -> head advance (ack then nothing).
        self.assertLess(ack_write, counter)
        self.assertLess(ack_log, row_log)
        self.assertLess(counter, row_log)
        self.assertLess(row_log, head)
        # One consumed descriptor advances the head exactly once.
        self.assertEqual(
            self.page.count("p->cp_head_hi = (head + 1) % A6700_CP_RING_N;"), 1)

    def test_counter_is_one_per_published_act(self) -> None:
        self.assertEqual(self.page.count("s->img_set_acks[r.img_set_row]++;"), 1)
        self.assertEqual(self.src.count("s->img_set_acks[r.img_set_row]++;"), 1)
        # The per-row log prints the row name, its PID and all four counters.
        self.assertIn("a6700_cp_img_set_rows[r.img_set_row].name", self.page)
        self.assertIn("a6700_cp_img_set_rows[r.img_set_row].pid", self.page)
        self.assertIn("s->img_set_acks[0]", self.page)
        self.assertIn("A6700_CP_IMG_SET_BOUND", self.page)


class CpImgSetTripwireTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")
        cls.case = _case(_body(cls.src, "static A6700CpAct a6700_cp_classify("),
                         "case A6700_CP_IMG_SET_QID:", "        default:")

    def test_unknown_shape_is_a_named_tripwire(self) -> None:
        unknown = self.case[self.case.index("row = a6700_cp_img_set_row(r);"):]
        self.assertIn("if (row < 0) {", unknown)
        first = unknown[:unknown.index("if (s->img_set_acks[row]")]
        self.assertIn("r->img_set_tripwire = true;", first)
        self.assertIn("not one of the four decoded", first)
        self.assertIn("break;", first)
        self.assertNotIn("return A6700_CP_ACT_IMG_SET;", first)

    def test_per_row_bound_trips_before_the_ack(self) -> None:
        bound = self.case.index("if (s->img_set_acks[row] >= "
                                "A6700_CP_IMG_SET_BOUND) {")
        ret = self.case.index("return A6700_CP_ACT_IMG_SET;")
        self.assertLess(bound, ret)
        branch = self.case[bound:ret]
        self.assertIn("r->img_set_tripwire = true;", branch)
        self.assertIn("a6700_cp_img_set_rows[row].bound_why", branch)
        self.assertIn("break;", branch)
        # One counter per row, so a re-run of one row cannot starve another.
        self.assertIn("unsigned img_set_acks[4];", self.src)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-img-set TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("s->img_set_why_seen[w] == r.why", self.page)
        self.assertIn("no ack, nothing published", self.page)
        self.assertIn("request stays queued", self.page)
        # The tripwire names the body shape, including w2.
        self.assertIn("w2=0x%08x", self.page)
        self.assertIn("s->img_set_trips", self.page)

    def test_scan_line_and_heartbeat_are_flag_gated(self) -> None:
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_IMG_SET_QID && !s->seen_img_set &&",
                      scan)
        self.assertIn("ldl_le_p(d + 0x08) == A6700_CP_IMG_SET_LEN", scan)
        self.assertIn("s->img_set_ack", scan)
        self.assertIn("IMG request (dst 0x90030001, len %u)", scan)
        self.assertIn("cp-img-set-ack=on", scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        guard = tick.index("if (s->img_set_ack) {")
        self.assertLess(guard, tick.index('" img-set acks %u/%u/%u/%u trips "'))


class CpImgSetFlagOffTests(unittest.TestCase):
    """With the flag off the request keeps today's generic refusal."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_IMG_SET_QID:",
                         "        default:")

    def test_flag_off_is_the_unchanged_generic_refusal(self) -> None:
        gate = self.case.index("if (!s->img_set_ack || s->stage < 3) {")
        branch = self.case[gate:self.case.index("row = a6700_cp_img_set_row(r);")]
        self.assertIn('r->why = "destination not in the allow-list";', branch)
        self.assertIn("break;", branch)
        # No tripwire and no ack from the flag-off branch.
        self.assertNotIn("img_set_tripwire", branch)
        self.assertNotIn("A6700_CP_ACT_IMG_SET", branch)
        # The generic refusal text itself is byte-identical to the pre-existing
        # classifier text (run-cp-adfasync2/model.log:501).
        self.assertGreaterEqual(
            self.classify.count('r->why = "destination not in the allow-list";'),
            2)

    def test_default_arm_still_refuses_everything_else(self) -> None:
        default = self.classify[self.classify.index("        default:"):]
        self.assertIn('r->why = "destination not in the allow-list";', default)
        # No second destination was added to the imaging case.
        self.assertEqual(self.classify.count("case A6700_CP_IMG_SET_QID:"), 1)
        # The seq reply table still owns only its two decoded rows.
        start = self.src.index("static const A6700CpSeqRow a6700_cp_seq_rows[")
        table = self.src[start:self.src.index("\n};", start)]
        self.assertNotIn("0x90030001", table)


if __name__ == "__main__":
    unittest.main()
