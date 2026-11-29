"""Source-level pins for the a6700 boot-chain allow-list and page guards.

The cp_*_reply test modules pin each opt-in reply property's contract.  This
module pins what they do not: the stage-2 allow-list rows E9216 depends on
(the av-cam.bin decode rows and the five libObj/libAiDictionary fire-and-forget
classes), the guards that run before every destination case (a sync or
channel-1 request can never be acked by any row), the cp-peer prerequisite
hard error (all three of cp-stub/pcie-ep/pciedma), and the structural fact
that the REFUSE branch of the consume loop breaks before the ack block - a
regression that drops that break would re-ack refused requests every tick.

No QEMU process, firmware or camera input is involved.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

MACHINE = Path(__file__).resolve().parents[1] / "emulators/qemu-a6700/hw/arm/sony-a6700.c"


def _source() -> str:
    return MACHINE.read_text(encoding="utf-8")


def _body(text: str, start: int) -> str:
    """Return the brace-balanced block starting at `start` (a '{' index)."""
    i = start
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
    raise AssertionError("unterminated block")


def _case(text: str, label: str, stop: str) -> str:
    start = text.index(label)
    return text[start:text.index(stop, start)]


class AllowListRowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.classify = _body(cls.src, cls.src.index(
            "static A6700CpAct a6700_cp_classify(", cls.src.index("{")))

    def test_av_cam_notify_row_is_src_pinned(self) -> None:
        """The E9215 idx-19 freeze row: {0x0092015A,1,1,0} with the decoded
        av-cam src.  The wrapper's {1,0,0} rule must stay a separate class."""
        case = _case(self.classify, "case 0x928708F7U:", "case 0x902808ADU:")
        self.assertIn("r->w[2] == 0 && r->w[3] == 0", case)
        self.assertIn("r->w[2] == 1 && r->w[3] == 0", case)
        self.assertIn("r->src == 0x82C408AEU", case)
        # The src pin is required only for the w2=1 variant, never for the
        # upm wrapper's {1,0,0} rule.
        w20 = case.index("r->w[2] == 0 && r->w[3] == 0")
        self.assertLess(w20, case.index("r->src == 0x82C408AEU"))
        self.assertEqual(case.count("return A6700_CP_ACT_ACK;"), 2)

    def test_av_cam_relay_row_matches_the_decoded_sub_ids(self) -> None:
        case = _case(self.classify, "case 0x902808ADU:", "case A6700_CP_UFP_QID:")
        self.assertIn("r->len != 36", case)
        for sub in ("0x902808C1U", "0x902808C2U", "0x902808C3U",
                    "0x902808C4U", "0x902802CBU"):
            self.assertIn(sub, case)
        self.assertIn("ldl_le_p(body + 0x20)", case)
        self.assertIn("return A6700_CP_ACT_ACK;", case)

    def test_five_ack_ok_classes_keep_their_decoded_shapes(self) -> None:
        for dst, needle in (
            ("0x9101085CU", "r->len == 16 && r->w[0] == 1"),
            ("0x9101085CU", "r->len == 8 && (r->w[0] == 2 || r->w[0] == 5)"),
            ("0x916C0738U", "r->len == 16"),
            ("0x92A007ECU", "r->len == 0x38"),
            ("0x92F00962U", "r->len == 4 && (r->w[0] == 1 || r->w[0] == 3)"),
            ("0x92F00962U", "r->len == 0x68"),
            ("0x92B4086FU", "r->len == 1504"),
        ):
            case = _case(self.classify, f"case {dst}:", "case A6700_CP_UFP_QID:")
            self.assertIn(needle, case, f"{dst}: {needle} missing")
            self.assertIn("return A6700_CP_ACT_ACK;", case)

    def test_every_row_is_stage_gated(self) -> None:
        for dst in ("0x928708F7U", "0x902808ADU", "0x9101085CU",
                    "0x916C0738U", "0x92A007ECU", "0x92F00962U",
                    "0x92B4086FU"):
            case = _case(self.classify, f"case {dst}:", "case A6700_CP_UFP_QID:")
            self.assertIn("s->stage < 2", case, f"{dst} lost its stage gate")
            self.assertLess(case.index("s->stage < 2"),
                            case.index("return A6700_CP_ACT_ACK;"))


class GuardOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()
        cls.classify = _body(cls.src, cls.src.index(
            "static A6700CpAct a6700_cp_classify(", cls.src.index("{")))

    def test_status_mode_sync_channel_guards_precede_every_case(self) -> None:
        switch = self.classify.index("switch (r->dst)")
        for guard in ("r->status != 1",
                      "(mode == 1) != (r->waiter != 0)",
                      "sync request: 0xf64/0x3160 paths not modelled",
                      "channel 1: no doorbell line modelled",
                      "payload PA outside AP DRAM or len < 4"):
            self.assertLess(self.classify.index(guard), switch,
                            f"guard {guard!r} moved behind the switch")
        # Every ack reachable from a case is therefore behind all five guards.
        first_ack = self.classify.index("return A6700_CP_ACT_ACK;")
        self.assertLess(switch, first_ack)

    def test_refuse_branch_breaks_before_the_ack_block(self) -> None:
        page = _body(self.src, self.src.index(
            "static bool a6700_cp_peer_page(", self.src.index("{")))
        refuse = _body(page, page.index("if (act == A6700_CP_ACT_REFUSE) {"))
        stripped = refuse.rstrip()
        self.assertTrue(stripped.endswith("break;\n        }"),
                        "the REFUSE branch must end in break before the ack "
                        "block, or a refused request is re-acked every tick")


class PeerPrerequisiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _source()

    def test_cp_peer_hard_error_names_all_three_prerequisites(self) -> None:
        self.assertIn('error_report("cp-peer requires cp-stub=on, pciedma=on '
                      "and pcie-ep=on: ", self.src)

    def test_cp_peer_property_description_matches(self) -> None:
        # The description is split across two C string literals.
        self.assertIn("(requires cp-stub=on, pcie-ep=on and ", self.src)
        self.assertLess(self.src.index("(requires cp-stub=on, pcie-ep=on and "),
                        self.src.index("pciedma=on; default: ",
                                       self.src.index(
                                           "(requires cp-stub=on, pcie-ep=on")))

    def test_reply_properties_require_cp_peer(self) -> None:
        for prop in ("cp-dmm-reply", "cp-opt-reply", "cp-capid-reply",
                     "cp-capidtbl-reply", "cp-seq-reply"):
            self.assertIn(f'error_report("{prop} requires cp-peer=on',
                          self.src, f"{prop} lost its cp-peer hard error")


if __name__ == "__main__":
    unittest.main()
