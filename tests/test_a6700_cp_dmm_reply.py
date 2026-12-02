"""Source-level checks for the opt-in a6700 ``cp-dmm-reply`` machine property.

The a6700 machine has no C unit-test harness, and QEMU runs are owned by a
later phase, so the property cannot be exercised by booting the model here.
These tests read the machine source instead (the repository's existing pattern
for C-side contracts, see tests/test_qemu_peripherals_and_models.py) and pin
the parts that a regression would silently change:

  * the property is registered as a boolean and hard-errors without cp-peer;
  * the default 0x9061003C refusal stays the same when the flag is off;
  * the 0x92840747 ADF path is only named under the flag, never answered;
  * the decoded 0x8020 reply layout keeps its field widths (u16 at +0x08 and
    +0x0a: a u32 store there zeroed the handle's low half in the first sketch);
  * the reply is stage-3 only and reuses the single cp-peer publisher.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"


def _source() -> str:
    return MACHINE.read_text(encoding="utf-8")


def _body(text: str, signature: str) -> str:
    """Return the definition of `signature` up to its matching closing brace.

    Comment- and string-aware, so braces inside literals (the decoded
    {"0x0092015A", 1, 0, 0} refusal text) do not end the scan early.
    """
    start = text.index(signature)
    i = text.index("{", start)
    depth = 0
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if ch == "/" and nxt == "*":
            i = text.index("*/", i + 2) + 2
            continue
        if ch == "/" and nxt == "/":
            i = text.index("\n", i + 1) + 1
            continue
        if ch in "\"'":
            quote = ch
            i += 1
            while text[i] != quote:
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
        i += 1
    raise AssertionError(f"unterminated definition: {signature}")


def _case(text: str, label: str, stop: str) -> str:
    start = text.index(label)
    return text[start:text.index(stop, start)]


class CpDmmReplyPropertyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()

    def test_property_is_a_boolean(self) -> None:
        self.assertRegex(
            self.src,
            r"object_class_property_add_bool\(oc, \"cp-dmm-reply\",\s*"
            r"sony_a6700_get_cp_dmm_reply,\s*sony_a6700_set_cp_dmm_reply\);",
        )
        getter = _body(self.src, "static bool sony_a6700_get_cp_dmm_reply(")
        setter = _body(self.src, "static void sony_a6700_set_cp_dmm_reply(")
        self.assertIn("s->cp_dmm_reply", getter)
        self.assertIn("s->cp_dmm_reply = value", setter)

    def test_requires_cp_peer_with_a_hard_error(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        guard = re.search(
            r"if \(ms->cp_dmm_reply && !ms->cp_peer\) \{\s*"
            r"error_report\(\"cp-dmm-reply requires cp-peer=on", init)
        self.assertIsNotNone(guard)
        # The prerequisite is checked before the ring shadow is allocated.
        self.assertLess(guard.start(), init.index("migrate_add_blocker"))

    def test_flag_reaches_the_stub_and_stage_note(self) -> None:
        init = _body(self.src, "static void sony_a6700_init(MachineState *machine)")
        self.assertIn("cp->dmm_reply = ms->cp_dmm_reply;", init)
        self.assertIn("cp->dmm_reply && cp->stage < 3", init)


class CpDmmReplyDefaultRefusalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.classify = _body(cls.src, "static A6700CpAct a6700_cp_classify(")
        cls.dmm_case = _case(cls.classify, "case A6700_CP_DMM_QID:",
                             "case A6700_CP_ADF_QID:")

    def test_default_refusal_text_is_unchanged_and_guarded(self) -> None:
        text = "DMM 0x9061003C: reply is a separate opt-in, not modelled"
        self.assertIn(text, self.dmm_case)
        guard = self.dmm_case.index("if (!s->dmm_reply) {")
        self.assertLess(guard, self.dmm_case.index(text))
        # The refusal branch must end in the generic refuse action, never ack.
        self.assertNotIn("return A6700_CP_ACT_ACK", self.dmm_case)

    def test_stage_three_only(self) -> None:
        self.assertIn("if (s->stage < 3) {", self.dmm_case)
        self.assertLess(self.dmm_case.index("if (s->stage < 3) {"),
                        self.dmm_case.index("a6700_cp_dmm_is_alloc"))
        self.assertIn("return A6700_CP_ACT_DMM;", self.dmm_case)

    def test_alloc_without_reply_qid_is_refused(self) -> None:
        self.assertIn("r->src == 0", self.dmm_case)
        self.assertIn("alloc with reply qid 0", self.dmm_case)

    def test_adf_is_tripwired_only_under_the_flag(self) -> None:
        adf = _case(self.classify, "case A6700_CP_ADF_QID:", "default:")
        self.assertIn("if (!s->dmm_reply) {", adf)
        self.assertLess(adf.index("if (!s->dmm_reply) {"),
                        adf.index("r->tripwire = true;"))
        self.assertIn("ADF 0x92840747", adf)
        self.assertNotIn("return A6700_CP_ACT_ACK", adf)
        self.assertNotIn("return A6700_CP_ACT_CMD4", adf)
        self.assertNotIn("return A6700_CP_ACT_DMM", adf)


class CpDmmDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.matcher = _body(cls.src, "static bool a6700_cp_dmm_is_alloc(")
        cls.reply = _body(cls.src, "static void a6700_cp_dmm_build_reply(")

    def test_request_match_is_byte_exact(self) -> None:
        self.assertIn("r->len != A6700_CP_DMM_REQ_LEN", self.matcher)
        self.assertIn("stw_le_p(want + 0x00, A6700_CP_DMM_T_ALLOC)", self.matcher)
        self.assertIn("stl_le_p(want + 0x04, A6700_CP_DMM_UNIT)", self.matcher)
        self.assertIn("stl_le_p(want + 0x0c, 0xffffffffU)", self.matcher)
        self.assertIn("stw_le_p(want + 0x14, 0)", self.matcher)
        self.assertIn("stw_le_p(want + 0x16, 1)", self.matcher)
        # The comparison is over the whole 0x28-byte body, not a prefix.
        self.assertIn("memcmp(got, want, sizeof(want))", self.matcher)

    def test_constants_match_the_decoded_contract(self) -> None:
        for name, value in (
            ("A6700_CP_DMM_QID", "0x9061003CU"),
            ("A6700_CP_ADF_QID", "0x92840747U"),
            ("A6700_CP_DMM_REQ_LEN", "0x28U"),
            ("A6700_CP_DMM_REPLY_LEN", "0x28U"),
            ("A6700_CP_DMM_T_ALLOC", "0x20U"),
            ("A6700_CP_DMM_T_FREE", "0x23U"),
            ("A6700_CP_DMM_T_ICDT", "0x2AU"),
            ("A6700_CP_DMM_UNIT", "0x63AU"),
            ("A6700_CP_DMM_MAX_ALLOC", "2U"),
            ("A6700_CP_DMM_HANDLE", "0x8001U"),
            ("A6700_CP_DMM_EXTENT", "0x39F00000ULL"),
            # E9249: the icdt resolver size-checks the same handle's extent
            # against the measured 0x140000-byte OSD transfer, so the alloc
            # (0x8020) and resolve (0x802a) replies share one 2 MiB value
            # (was the first [A] 0x80000).
            ("A6700_CP_DMM_EXT_SIZE", "0x200000U"),
            ("A6700_CP_DMM_TAG0", "0x13U"),
        ):
            self.assertRegex(self.src, rf"#define {name}\s+{re.escape(value)}")

    def test_reply_field_widths(self) -> None:
        self.assertIn("memset(out, 0, A6700_CP_DMM_REPLY_LEN)", self.reply)
        self.assertIn("stw_le_p(out + 0x00, 0x8020)", self.reply)
        self.assertIn("stw_le_p(out + 0x02, 0)", self.reply)
        self.assertIn("stw_le_p(out + 0x06, A6700_CP_DMM_TAG0 + k)", self.reply)
        self.assertIn("stw_le_p(out + 0x08, 1)", self.reply)
        self.assertIn("stw_le_p(out + 0x0a, 0)", self.reply)
        self.assertIn("stl_le_p(out + 0x0c, A6700_CP_DMM_HANDLE + k)", self.reply)
        self.assertIn("stl_le_p(out + 0x10, ldl_le_p(r->raw + 0x04))", self.reply)
        self.assertIn("stq_le_p(out + 0x18, A6700_CP_DMM_EXTENT)", self.reply)
        self.assertIn("stl_le_p(out + 0x20, A6700_CP_DMM_EXT_SIZE)", self.reply)
        # The superseded sketch's u32 stores at +8/+0xa clobbered the handle.
        self.assertNotIn("stl_le_p(out + 0x08", self.reply)
        self.assertNotIn("stl_le_p(out + 0x0a", self.reply)

    def test_reply_golden_store_block_is_ordered_and_complete(self) -> None:
        # The exact ordered store block of the decoded 0x8020 reply; a store
        # moved, dropped or inserted anywhere in this list fails here.
        block = (
            "stw_le_p(out + 0x00, 0x8020)",
            "stw_le_p(out + 0x02, 0)",
            "stw_le_p(out + 0x06, A6700_CP_DMM_TAG0 + k)",
            "stw_le_p(out + 0x08, 1)",
            "stw_le_p(out + 0x0a, 0)",
            "stl_le_p(out + 0x0c, A6700_CP_DMM_HANDLE + k)",
            "stl_le_p(out + 0x10, ldl_le_p(r->raw + 0x04))",
            "stq_le_p(out + 0x18, A6700_CP_DMM_EXTENT)",
            "stl_le_p(out + 0x20, A6700_CP_DMM_EXT_SIZE)",
        )
        pos = -1
        for store in block:
            nxt = self.reply.index(store, pos + 1)
            self.assertLess(pos, nxt, f"store block out of order at {store}")
            pos = nxt
        # The decoded never-written offsets (+0x04/+0x14/+0x1c/+0x24) stay
        # unwritten: only the zeroing memset may touch them.
        for off in ("0x04", "0x14", "0x1c", "0x24"):
            self.assertNotRegex(self.reply,
                                rf"(stl|stw|stq)_le_p\(out \+ {re.escape(off)},")

    def test_wrong_width_at_tag_is_pinned_out(self) -> None:
        # A u32/u64 store at +0x06 would clobber the extent count at +0x08.
        self.assertNotIn("stl_le_p(out + 0x06", self.reply)
        self.assertNotIn("stq_le_p(out + 0x06", self.reply)

    def test_is_alloc_rereads_the_full_body(self) -> None:
        # The match is against a fresh full 0x28-byte read of validated AP
        # DRAM, not the 32-byte generic decode prefix kept in r->raw.
        self.assertIn("uint8_t got[A6700_CP_DMM_REQ_LEN]", self.matcher)
        self.assertIn("a6700_cp_read(s->as, r->pa, got, sizeof(got))",
                      self.matcher)
        self.assertIn("if (!memcmp(got, want, sizeof(want)))", self.matcher)


class CpDmmPublishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.page = _body(cls.src, "static bool a6700_cp_peer_page(")

    def test_reply_reuses_the_single_cp_peer_publisher(self) -> None:
        # One descriptor writer for both messages, not a second copy.
        self.assertEqual(self.src.count("stl_le_p(md + 0x0c, m->dst);"), 1)
        self.assertEqual(self.src.count("a6700_cp_peer_put32(s, page, "
                                        "A6700_CP_SLOTS + 4, new_tail)"), 1)
        self.assertIn("act == A6700_CP_ACT_CMD4 || act == A6700_CP_ACT_DMM",
                      self.page)

    def test_tripwire_refuses_before_any_ack(self) -> None:
        trip = self.page.index("cp-dmm TRIPWIRE")
        ack = self.page.index("CP->AP ack of the request")
        self.assertLess(trip, ack)
        self.assertIn("if (r.tripwire) {", self.page)
        self.assertIn("no ack, no reply, request stays", self.page)


if __name__ == "__main__":
    unittest.main()
