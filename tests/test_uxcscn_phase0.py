"""Tests for the #uxcscn Phase 0 shard map, validator, and status renderer."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "research"))

import render_uxcscn_status as renderer  # noqa: E402
import uxcscn_dashboard as dashboard  # noqa: E402

ARTIFACTS = ROOT / "artifacts" / "tests"
SHARDS = ("X1A_core", "X1B_empty")


def denominators() -> dict:
    return {
        "schema_version": 1,
        "meta": {
            "corpus": "synthetic-uxcscn",
            "container_count": 2,
            "uxc_magic_count": 1,
            "uxd_magic_count": 1,
        },
        "shards": list(SHARDS),
        "containers": ["viewRootPowerSw.uxc", "image_cmn_169.uxc"],
        "anchors": ["uxc.parser", "uxc.unlocated"],
    }


def _base_shard(shard_id: str, title: str) -> dict:
    return {
        "schema_version": 1,
        "shard": shard_id,
        "title": title,
        "phase": 1,
        "summary": "synthetic shard",
        "owner": "unassigned",
        "status": "UNMAPPED",
        "questions": ["What is this shard's question?"],
        "deliverable": "A synthetic deliverable.",
        "scope": {"containers": 0, "anchors": 0},
        "items": {"containers": [], "anchors": []},
        "notes": [],
    }


def shards() -> dict[str, dict]:
    core = _base_shard("X1A_core", "synthetic core")
    core["items"]["containers"] = [
        {
            "name": "viewRootPowerSw.uxc",
            "size": 2192,
            "sha256": "0" * 64,
            "magic": "uxc\\x07",
            "table_mode": 0,
            "resource_file_id": "0x0030",
            "entry_count": 13,
            "valid_entries": 8,
            "first_res_id": "0x7e060000",
            "state": "DECOMPILED",
            "evidence": ["E0857", "map:uxcscn#UXC05"],
            "note": "",
        },
        {
            "name": "image_cmn_169.uxc",
            "size": 1024,
            "sha256": "1" * 64,
            "magic": "uxd\\x07",
            "table_mode": 0,
            "resource_file_id": "0x002e",
            "entry_count": 2,
            "valid_entries": 2,
            "first_res_id": "0x1a05c000",
            "state": "LOCATED",
            "evidence": ["E0857", "index:uxcscn_map"],
            "note": "",
        },
    ]
    core["items"]["anchors"] = [
        {
            "id": "uxc.parser",
            "address": "0x0079d4b4",
            "kind": "function_range",
            "title": "uxc parser",
            "state": "DECOMPILED",
            "evidence": ["E0513", "E0857"],
            "goal": "Decode u8[1].",
            "note": "",
        },
        {
            "id": "uxc.unlocated",
            "address": None,
            "kind": "question",
            "title": "unlocated question",
            "state": "UNMAPPED",
            "evidence": ["map:uxcscn#UXC01"],
            "goal": "Locate it.",
            "note": "",
        },
    ]
    core["scope"] = {"containers": 2, "anchors": 2}
    return {"X1A_core": core, "X1B_empty": _base_shard("X1B_empty", "synthetic empty")}


class ValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.denominators = denominators()
        self.shards = shards()

    def test_valid_fixture_passes(self) -> None:
        dashboard.validate(self.denominators, self.shards)

    def test_missing_shard_fails(self) -> None:
        del self.shards["X1B_empty"]
        with self.assertRaisesRegex(dashboard.DashboardError, "missing shards"):
            dashboard.validate(self.denominators, self.shards)

    def test_unknown_shard_fails(self) -> None:
        self.shards["X9_extra"] = _base_shard("X9_extra", "extra")
        with self.assertRaisesRegex(dashboard.DashboardError, "not in denominators"):
            dashboard.validate(self.denominators, self.shards)

    def test_dropped_container_fails(self) -> None:
        self.shards["X1A_core"]["items"]["containers"].pop()
        self.shards["X1A_core"]["scope"]["containers"] = 1
        with self.assertRaisesRegex(dashboard.DashboardError, "in no shard"):
            dashboard.validate(self.denominators, self.shards)

    def test_duplicate_container_fails(self) -> None:
        dup = copy.deepcopy(self.shards["X1A_core"]["items"]["containers"][0])
        self.shards["X1B_empty"]["items"]["containers"].append(dup)
        self.shards["X1B_empty"]["scope"]["containers"] = 1
        with self.assertRaisesRegex(dashboard.DashboardError, "appears in both"):
            dashboard.validate(self.denominators, self.shards)

    def test_extra_container_fails(self) -> None:
        extra = copy.deepcopy(self.shards["X1A_core"]["items"]["containers"][0])
        extra["name"] = "extra.uxc"
        self.shards["X1B_empty"]["items"]["containers"].append(extra)
        self.shards["X1B_empty"]["scope"]["containers"] = 1
        with self.assertRaisesRegex(dashboard.DashboardError, "not in the denominators"):
            dashboard.validate(self.denominators, self.shards)

    def test_invalid_state_fails(self) -> None:
        self.shards["X1A_core"]["items"]["containers"][0]["state"] = "DONE"
        with self.assertRaisesRegex(dashboard.DashboardError, "invalid state"):
            dashboard.validate(self.denominators, self.shards)

    def test_scope_counter_mismatch_fails(self) -> None:
        self.shards["X1A_core"]["scope"]["anchors"] = 1
        with self.assertRaisesRegex(dashboard.DashboardError, "scope.anchors"):
            dashboard.validate(self.denominators, self.shards)

    def test_malformed_evidence_fails(self) -> None:
        self.shards["X1A_core"]["items"]["anchors"][0]["evidence"] = ["looked at it"]
        with self.assertRaisesRegex(dashboard.DashboardError, "malformed evidence"):
            dashboard.validate(self.denominators, self.shards)

    def test_empty_evidence_fails(self) -> None:
        self.shards["X1A_core"]["items"]["anchors"][0]["evidence"] = []
        with self.assertRaisesRegex(dashboard.DashboardError, "non-empty list"):
            dashboard.validate(self.denominators, self.shards)

    def test_address_pinned_anchor_cannot_be_unmapped(self) -> None:
        self.shards["X1A_core"]["items"]["anchors"][0]["state"] = "UNMAPPED"
        with self.assertRaisesRegex(dashboard.DashboardError, "cannot be UNMAPPED"):
            dashboard.validate(self.denominators, self.shards)

    def test_unlocated_anchor_must_stay_unmapped(self) -> None:
        self.shards["X1A_core"]["items"]["anchors"][1]["state"] = "LOCATED"
        with self.assertRaisesRegex(dashboard.DashboardError, "no address"):
            dashboard.validate(self.denominators, self.shards)


class ArithmeticTests(unittest.TestCase):
    def test_maturity_and_state_totals(self) -> None:
        result = dashboard.compute(denominators(), shards())
        overall = result["overall"]
        self.assertEqual(overall["objects"], 4)
        # 2 DECOMPILED (0.6) + 1 LOCATED (0.25) + 1 UNMAPPED (0.0)
        self.assertEqual(overall["states"]["DECOMPILED"], 2)
        self.assertEqual(overall["states"]["LOCATED"], 1)
        self.assertEqual(overall["states"]["UNMAPPED"], 1)
        self.assertAlmostEqual(overall["maturity"], (0.6 * 2 + 0.25) / 4)

    def test_empty_shard_is_zero(self) -> None:
        result = dashboard.compute(denominators(), shards())
        self.assertEqual(result["shards"]["X1B_empty"]["maturity"], 0.0)


class CommandAndRealMapTests(unittest.TestCase):
    def setUp(self) -> None:
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        self.dir = ARTIFACTS / f"uxcscn-phase0-{uuid.uuid4().hex[:8]}"
        (self.dir / "shards").mkdir(parents=True)
        (self.dir / "denominators.json").write_text(
            json.dumps(denominators(), indent=2), encoding="utf-8"
        )
        for sid, payload in shards().items():
            (self.dir / "shards" / f"{sid}.json").write_text(
                json.dumps(payload, indent=2), encoding="utf-8"
            )

    def tearDown(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_dashboard_check_and_tamper_rejection(self) -> None:
        self.assertEqual(dashboard.main(["--check", "--out", str(self.dir)]), 0)
        path = self.dir / "shards" / "X1A_core.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["items"]["anchors"][0]["evidence"] = ["trust me"]
        path.write_text(json.dumps(payload), encoding="utf-8")
        self.assertEqual(dashboard.main(["--check", "--out", str(self.dir)]), 1)

    def test_renderer_idempotence_and_stale_detection(self) -> None:
        doc = self.dir / "UXCSCN_RESEARCH_MAP.md"
        doc.write_text(
            f"# Header\n\n{renderer.MARKER_BEGIN}\nstale\n{renderer.MARKER_END}\n\nFooter\n",
            encoding="utf-8",
        )
        self.assertEqual(renderer.main(["--check", "--doc", str(doc), "--map", str(self.dir)]), 1)
        self.assertEqual(renderer.main(["--write", "--doc", str(doc), "--map", str(self.dir)]), 0)
        self.assertEqual(renderer.main(["--check", "--doc", str(doc), "--map", str(self.dir)]), 0)
        _path, changed_again = renderer.update(doc, self.dir, write=True)
        self.assertFalse(changed_again)

    def test_shipped_uxcscn_map_validates_and_tamper_fails(self) -> None:
        real_map = ROOT / "docs" / "uxcscn-map"
        result = dashboard.check(real_map)
        self.assertEqual(result["counts"]["containers"], 228)
        self.assertEqual(result["counts"]["anchors"], 12)
        self.assertEqual(result["overall"]["objects"], 240)
        copy_dir = self.dir / "real_copy"
        shutil.copytree(real_map, copy_dir)
        self.assertEqual(dashboard.main(["--check", "--out", str(copy_dir)]), 0)
        p = copy_dir / "shards" / "X9R_residue.json"
        data = json.loads(p.read_text(encoding="utf-8"))
        data["items"]["containers"].pop()
        p.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(dashboard.main(["--check", "--out", str(copy_dir)]), 1)


if __name__ == "__main__":
    unittest.main()
