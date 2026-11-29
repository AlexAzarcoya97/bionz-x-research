"""Source-level checks for the opt-in a6700 ``cp-osd-reply`` property.

Same pattern as tests/test_a6700_cp_seq_reply.py: the machine source is read
(no QEMU process, firmware or camera input) and the parts a regression would
silently change are pinned: property wiring, the exact O1/O2 rows on
0x9281074E, the [A] reply handle, the bounds, the tripwire and the unchanged
flag-off refusal.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from tests.test_a6700_cp_seq_reply import _body, _case

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"


class CpOsdReplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = MACHINE.read_text(encoding="utf-8")
        cls.init = _body(cls.src, "static void sony_a6700_init(MachineState *machine)")
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.case = _case(cls.classify, "case A6700_CP_OSD_QID:",
                         "        case A6700_CP_SEQ_HDMI_QID:")
        cls.shape = _body(cls.src, "static A6700CpAct a6700_cp_osd_shape(")
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_property_is_a_boolean_default_off(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-osd-reply\",\s*"
            r"sony_a6700_get_cp_osd_reply,\s*sony_a6700_set_cp_osd_reply\);")
        self.assertIn("s->cp_osd_reply = value",
                      _body(self.src, "static void sony_a6700_set_cp_osd_reply("))
        self.assertIn("bool cp_osd_reply;", self.src)
        self.assertNotIn("cp_osd_reply", _body(
            self.src, "static void sony_a6700_instance_init(Object *obj)"))

    def test_requires_cp_peer_and_reaches_stub(self) -> None:
        guard = re.search(
            r"if \(ms->cp_osd_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-osd-reply requires cp-peer=on", self.init)
        self.assertIsNotNone(guard)
        self.assertIn("exit(1);", self.init[guard.start():guard.start() + 500])
        self.assertIn("cp->osd_reply = ms->cp_osd_reply;", self.init)
        self.assertIn("cp->osd_reply && cp->stage < 3", self.init)

    def test_flag_off_refusal_is_generic(self) -> None:
        self.assertIn("if (s->osd_reply && s->stage >= 3) {", self.case)
        self.assertIn("return a6700_cp_osd_shape(s, r);", self.case)
        tail = self.case[self.case.index("return a6700_cp_osd_shape"):]
        self.assertIn('r->why = "destination not in the allow-list";', tail)
        self.assertNotIn("tripwire", tail)
        self.assertRegex(self.src, r"#define A6700_CP_OSD_QID\s+0x9281074EU")

    def test_rows_match_exactly(self) -> None:
        self.assertIn("r->len == 8 && r->w[1] == 0", self.shape)
        self.assertIn("r->w[0] == 0x00002001U && (r->src >> 16) == 0x8280",
                      self.shape)
        self.assertIn("r->w[0] == 0x00002002U && r->src == 0x8280074DU",
                      self.shape)
        self.assertEqual(self.shape.count("return A6700_CP_ACT_OSD;"), 1)
        self.assertEqual(self.shape.count("return A6700_CP_ACT_OSD_ACK;"), 1)
        self.assertNotIn("switch", self.shape)

    def test_bounds_and_tripwire(self) -> None:
        self.assertRegex(self.src, r"#define A6700_CP_OSD_BOUND\s+8U")
        self.assertIn("s->osd_replies >= A6700_CP_OSD_BOUND", self.shape)
        self.assertIn("s->osd_acks >= A6700_CP_OSD_BOUND", self.shape)
        final = self.shape[self.shape.rindex("r->osd_tripwire = true;"):]
        self.assertTrue(final.rstrip().endswith("return A6700_CP_ACT_REFUSE;\n}"))
        for m in re.finditer(r"r->osd_tripwire = true;", self.shape):
            branch = self.shape[m.end():]
            branch = branch[:branch.index("return A6700_CP_ACT_REFUSE;")]
            self.assertNotRegex(branch, r"return A6700_CP_ACT_(?!REFUSE)")
        self.assertLess(self.page.index("cp-osd TRIPWIRE"),
                        self.page.index("CP->AP ack of the request"))
        self.assertIn("s->osd_why_seen[w] == r.why", self.page)

    def test_o1_reply_shape(self) -> None:
        start = self.page.index("} else if (act == A6700_CP_ACT_OSD) {\n"
                                "                m->len")
        branch = self.page[start:self.page.index(
            "} else if (act == A6700_CP_ACT_SEQ) {", start)]
        self.assertRegex(self.src, r"#define A6700_CP_OSD_REPLY_LEN\s+0x20U")
        self.assertIn("m->len = A6700_CP_OSD_REPLY_LEN;", branch)
        self.assertIn("m->src = A6700_CP_OSD_QID;", branch)
        self.assertEqual(re.findall(r"\bst[a-z]*_(?:le_)?p\(", branch),
                         ["stl_le_p("])
        self.assertIn("stl_le_p(m->data + 0x08, A6700_CP_DMM_HANDLE);", branch)
        self.assertNotIn("m->dst =", branch)
        self.assertRegex(self.src, r"#define A6700_CP_DMM_HANDLE\s+0x8001U")

    def test_publish_and_ack_paths(self) -> None:
        need = self.page[self.page.index("need_msg = act == A6700_CP_ACT_CMD4"):
                         self.page.index("if (!a6700_cp_peer_room(s, page, "
                                         "false, p->cp_tail_lo))")]
        self.assertIn("act == A6700_CP_ACT_OSD ||", need)
        self.assertNotIn("A6700_CP_ACT_OSD_ACK", need)   # O2 publishes nothing
        self.assertIn("s->osd_replies++;", self.page)
        self.assertIn("s->osd_acks++;", self.page)
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)

    def test_contract_comment_and_scan_heartbeat(self) -> None:
        comment = self.src[self.src.index("cp-osd-reply=on: the two osdTrans"):
                           self.src.index("#define A6700_CP_OSD_QID")]
        for token in ("cp-9281074e-decode.md", "[A] assumption",
                      "interchip_transfer_async", "icdt-handle-resolve",
                      "0x9061003C", "pciedma", "DOES NOT PRODUCE VISIBLE"):
            self.assertIn(token, comment)
        scan = _body(self.src, "static void a6700_cp_peer_scan(")
        self.assertIn("dst == A6700_CP_OSD_QID && !s->seen_osd && s->osd_reply",
                      scan)
        tick = _body(self.src, "static void a6700_cp_peer_tick(")
        self.assertIn("if (s->osd_reply) {", tick)
        self.assertIn('" osd replies %u acks %u trips %u"', tick)


if __name__ == "__main__":
    unittest.main()
