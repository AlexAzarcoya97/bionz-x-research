"""Tests for the vcdcodec Phase-0 shard schema, conservation and status block.

Every fixture is synthetic: no firmware image, no SQLite index and no tracked
document is touched. The arithmetic and validation cases use hand-written shards
so a wrong state or a missing item fails here rather than in a report.
"""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "research"))

import render_vcdcodec_status as renderer  # noqa: E402
import vcdcodec_dashboard as dashboard  # noqa: E402
import vcdcodec_indexer as indexer  # noqa: E402

ARTIFACTS = ROOT / "artifacts" / "tests"
SHA = "0" * 64


def _empty_coverage() -> dict[str, dict[str, int]]:
    return {
        "functions": {"total": 0, "unmapped": 0, "located": 0,
                      "decompiled": 0, "spec_ready": 0},
        "strings": {"total": 0, "unmapped": 0, "located": 0,
                    "decompiled": 0, "spec_ready": 0},
    }


def _shard(shard_id: str) -> dict:
    shard = indexer.SHARD_BY_ID[shard_id]
    return {
        "schema_version": 1,
        "shard": shard_id,
        "title": shard.title,
        "phase": shard.phase,
        "milestone": shard.milestone,
        "owner": "unassigned",
        "status": "UNMAPPED",
        "scope": {"anchors": 0, "containers": 0, "questions": 0},
        "items": {"anchors": [], "containers": [], "questions": []},
        "coverage": _empty_coverage(),
        "notes": ["synthetic fixture"],
    }


def _anchor(item_id: str, address: str | None, state: str) -> dict:
    return {"id": item_id, "kind": "function", "address": address, "state": state,
            "goal": "synthetic goal", "note": "synthetic note",
            "source": ["E0815"], "auto": {"address_pinned": address is not None}}


def _fixture() -> tuple[dict[str, dict], dict]:
    """Eight shards and a denominators file agreeing exactly."""
    shards = {shard_id: _shard(shard_id) for shard_id in indexer.SHARD_IDS}
    shards["C2B"]["items"]["anchors"] = [
        _anchor("anchor-located", "0x8000e6c0", "LOCATED"),
        _anchor("anchor-unmapped", None, "UNMAPPED"),
    ]
    shards["C2B"]["items"]["questions"] = [{
        "id": "Q-C2B-1", "kind": "question", "address": None, "state": "UNMAPPED",
        "goal": "synthetic question", "note": "synthetic note",
        "source": ["recipe/vcdcodec-phase0"], "auto": {},
    }]
    shards["C9R"]["items"]["containers"] = [{
        "id": "sa_synthetic.bin", "kind": "container", "address": None,
        "state": "UNMAPPED", "goal": "synthetic goal", "note": "synthetic note",
        "source": ["index/vcdcodec-scan"], "auto": {},
    }]
    shards["C9R"]["coverage"]["functions"] = {
        "total": 3, "unmapped": 2, "located": 1, "decompiled": 0, "spec_ready": 0,
    }
    shards["C9R"]["coverage"]["strings"] = {
        "total": 2, "unmapped": 0, "located": 0, "decompiled": 1, "spec_ready": 1,
    }
    for shard in shards.values():
        for kind in ("anchors", "containers", "questions"):
            shard["scope"][kind] = len(shard["items"][kind])
    base = {
        "schema_version": 1,
        "image": {"path": "synthetic.bin", "sha256": SHA, "size": 64,
                  "base": "0x80000000", "format": "MIPS32LE",
                  "version": "SYNTHETIC"},
        "sabin": {"total_files": 1, "magic": 1, "header_valid": 1,
                  "parse_fail": 0, "zma": 0, "sa_avc": 0},
        "denominators": {"anchors": 2, "containers": 1, "questions": 1,
                         "functions": 3, "strings": 2},
        "items": {
            "anchors": ["anchor-located", "anchor-unmapped"],
            "containers": ["sa_synthetic.bin"],
            "questions": ["Q-C2B-1"],
        },
        "shards": {shard.id: {"title": shard.title, "phase": shard.phase,
                              "milestone": shard.milestone}
                   for shard in indexer.SHARDS},
    }
    return shards, base


class MapFixture(unittest.TestCase):
    def setUp(self) -> None:
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        self.dir = ARTIFACTS / f"vcdcodec-phase0-{uuid.uuid4().hex[:8]}"
        self.dir.mkdir()
        self.shards, self.base = _fixture()
        self.write_fixture()

    def tearDown(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def write_fixture(self) -> None:
        (self.dir / "denominators.json").write_text(
            json.dumps(self.base, indent=2), encoding="utf-8")
        shard_dir = self.dir / "shards"
        shard_dir.mkdir(exist_ok=True)
        for shard_id, payload in self.shards.items():
            (shard_dir / indexer.SHARD_BY_ID[shard_id].file).write_text(
                json.dumps(payload, indent=2), encoding="utf-8")

    def run_check(self) -> tuple[int, str]:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            code = dashboard.main(["--check", "--out", str(self.dir)])
        return code, buffer.getvalue()


class SchemaTests(MapFixture):
    def test_weights_sum_to_one(self) -> None:
        self.assertAlmostEqual(sum(weight for _kind, weight in dashboard.WEIGHTS), 1.0)

    def test_a_clean_fixture_passes(self) -> None:
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_missing_item_is_rejected(self) -> None:
        self.shards["C2B"]["items"]["anchors"].pop()
        self.shards["C2B"]["scope"]["anchors"] = 1
        with self.assertRaises(dashboard.DashboardError):
            dashboard.validate(self.shards, self.base)

    def test_duplicate_item_is_rejected(self) -> None:
        self.shards["C9R"]["items"]["containers"].append(
            dict(self.shards["C9R"]["items"]["containers"][0]))
        self.shards["C9R"]["scope"]["containers"] = 2
        with self.assertRaises(dashboard.DashboardError):
            dashboard.validate(self.shards, self.base)

    def test_invalid_state_is_rejected(self) -> None:
        self.shards["C2B"]["items"]["anchors"][0]["state"] = "DONE"
        with self.assertRaises(dashboard.DashboardError):
            dashboard.validate(self.shards, self.base)

    def test_located_without_address_is_rejected(self) -> None:
        self.shards["C2B"]["items"]["anchors"][1]["state"] = "LOCATED"
        with self.assertRaises(dashboard.DashboardError):
            dashboard.validate(self.shards, self.base)

    def test_missing_evidence_is_rejected(self) -> None:
        self.shards["C2B"]["items"]["questions"][0]["source"] = []
        with self.assertRaises(dashboard.DashboardError):
            dashboard.validate(self.shards, self.base)

    def test_coverage_conservation_is_rejected(self) -> None:
        self.shards["C9R"]["coverage"]["functions"]["total"] = 4
        with self.assertRaises(dashboard.DashboardError):
            dashboard.validate(self.shards, self.base)


class CheckCommandTests(MapFixture):
    def test_check_catches_a_tampered_shard(self) -> None:
        self.shards["C9R"]["coverage"]["strings"]["spec_ready"] = 0
        self.write_fixture()
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("strings", output)
        self.assertIn("sum to", output)

    def test_check_catches_a_renamed_denominator_item(self) -> None:
        self.base["items"]["containers"] = ["sa_other.bin"]
        self.write_fixture()
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("not in the denominators", output)


class RendererTests(MapFixture):
    def setUp(self) -> None:
        super().setUp()
        self.doc = self.dir / "MAP.md"
        self.doc.write_text(
            "# hand-written head\n\n"
            f"{renderer.BEGIN_MARKER}\n"
            "{placeholder}\n"
            f"{renderer.END_MARKER}\n\n"
            "## hand-written tail\n",
            encoding="utf-8")

    def test_renderer_is_idempotent_and_preserves_prose(self) -> None:
        self.assertTrue(renderer.write(self.doc, self.dir))
        first = self.doc.read_text(encoding="utf-8")
        self.assertFalse(renderer.write(self.doc, self.dir))
        self.assertEqual(self.doc.read_text(encoding="utf-8"), first)
        self.assertTrue(renderer.check(self.doc, self.dir))
        self.assertTrue(first.startswith("# hand-written head"))
        self.assertTrue(first.rstrip().endswith("## hand-written tail"))
        self.assertNotIn("{placeholder}", first)

    def test_renderer_detects_a_stale_block(self) -> None:
        renderer.write(self.doc, self.dir)
        self.doc.write_text(
            self.doc.read_text(encoding="utf-8").replace("Phase-0 maturity", "stale"),
            encoding="utf-8")
        self.assertFalse(renderer.check(self.doc, self.dir))

    def test_renderer_refuses_a_document_without_markers(self) -> None:
        self.doc.write_text("# no block here\n", encoding="utf-8")
        with self.assertRaises(renderer.RenderError):
            renderer.write(self.doc, self.dir)


class SabinAndRoutingTests(unittest.TestCase):
    def test_parse_sabin_requires_magic_and_name(self) -> None:
        import struct
        good = struct.pack("<I", indexer.SABIN_MAGIC) + b"\x00" * 16 + \
            b"ZM_TEST_0x00" + b"\x00" * 32
        self.assertIsNotNone(indexer.parse_sabin(good))
        self.assertIsNone(indexer.parse_sabin(b"\x00" * 64))
        bad_name = bytearray(good)
        bad_name[0x14] = 0x01
        self.assertIsNone(indexer.parse_sabin(bytes(bad_name)))

    def test_phase0_routing(self) -> None:
        self.assertEqual(indexer.assign_container("sa_avce_quality_zma.bin"), "C2A")
        self.assertEqual(indexer.assign_container("sa_zima_startup.bin"), "C1A")
        self.assertEqual(indexer.assign_container("sa_aes_sha2.bin"), "C1B")
        self.assertEqual(indexer.assign_container("sa_avcd_compatible_zma.bin"), "C2D")
        self.assertEqual(indexer.assign_container("sa_apollo.bin"), "C9R")


if __name__ == "__main__":
    unittest.main()
