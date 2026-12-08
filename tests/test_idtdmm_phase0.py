"""Tests for the IDT_CAM / DMM Phase-0 scaffold.

The parsers are exercised on small synthetic buffers so the recipe's byte
layout is checked without firmware. The dashboard tests use a hand-written
seven-shard tree so a wrong state, evidence reference, summary or denominator
fails here rather than in a report. The renderer test proves that a second run
is byte-identical and that prose outside the markers survives.
"""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools" / "research"))

import idtdmm_dashboard as dashboard  # noqa: E402
import idtdmm_indexer as indexer  # noqa: E402
import render_idtdmm_status as renderer  # noqa: E402

STATES = dashboard.STATES


def summary(items):
    counts = {state: 0 for state in STATES}
    for item in items:
        if item.get("state") in counts:
            counts[item["state"]] += 1
    return {
        "total": len(items),
        "unmapped": counts["UNMAPPED"],
        "located": counts["LOCATED"],
        "decompiled": counts["DECOMPILED"],
        "spec_ready": counts["SPEC_READY"],
    }


def make_item(item_id, state="UNMAPPED", evidence=("E0035",), goal="answer it"):
    return {"id": item_id, "state": state, "evidence": list(evidence), "goal": goal}


def make_shard(domain, slug, phase, items, denominators, scope_open=False,
               complete=False, title=None):
    return {
        "schema_version": 1,
        "domain": domain,
        "slug": slug,
        "title": title or slug.replace("_", " "),
        "phase": phase,
        "owner": "unassigned",
        "status": "seeded",
        "scope_open": scope_open,
        "item_set_complete": complete,
        "denominators": denominators,
        "items": items,
        "summary": summary(items),
    }


def fixture_shards():
    return {
        "D1A_idt_header_directory.json": make_shard(
            "D1A", "idt_header_directory", 1, [make_item("a1", "LOCATED")],
            {"directory_entries": 2, "directory_used": 1}),
        "D1B_idt_mode_geometry.json": make_shard(
            "D1B", "idt_mode_geometry", 1, [make_item("b1")], {}),
        "D1C_idt_init_boundary.json": make_shard(
            "D1C", "idt_init_boundary", 1, [make_item("c1")], {}, scope_open=True),
        "D2A_dmm_extent_map.json": make_shard(
            "D2A", "dmm_extent_map", 2, [make_item("a2")], {"extent_headers": 2}),
        "D2B_dmm_opengate_budgets.json": make_shard(
            "D2B", "dmm_opengate_budgets", 2,
            [make_item("d1"), make_item("d2")],
            {"unit_rows": 2, "extent_headers": 2, "rules_per_extent_header": 64,
             "item_total": 2}, complete=True),
        "D2C_dmm_handle_abi.json": make_shard(
            "D2C", "dmm_handle_abi", 2, [make_item("c2")], {"unit_rows": 2}),
        "D9R_residue.json": make_shard(
            "D9R", "residue", 2, [],
            {"avcam_functions": 5, "avcam_commands": 2, "avcam_tags": 3,
             "avcam_mmio_pages": 4}, scope_open=True),
    }


def fixture_denominators():
    return {
        "schema_version": 1,
        "meta": {
            "idt": {"sha256": indexer.IDT_SHA256},
            "dmm": {"sha256": indexer.DMM_SHA256},
            "avcam": {"sha256": indexer.AVCAM_SHA256},
        },
        "idt": {"directory_entries": 2, "directory_used": 1},
        "dmm": {"extent_headers": 2, "unit_rows": 2, "rules_per_extent_header": 64},
        "avcam": {"functions": 5, "commands": 2, "tags": 3, "mmio_pages": 4},
    }


def write_docs(root: Path, denominators=None, shards=None):
    root.mkdir(parents=True, exist_ok=True)
    (root / "shards").mkdir(exist_ok=True)
    (root / "denominators.json").write_text(
        json.dumps(denominators or fixture_denominators()), encoding="utf-8")
    for name, shard in (shards or fixture_shards()).items():
        (root / "shards" / name).write_text(json.dumps(shard), encoding="utf-8")


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.docs = Path(self.temp.name) / "docs"
        write_docs(self.docs)

    def tearDown(self):
        self.temp.cleanup()

    def mutate(self, name, change, recompute=True):
        path = self.docs / "shards" / name
        shard = json.loads(path.read_text(encoding="utf-8"))
        if recompute:
            shard["summary"] = summary(shard["items"])
        change(shard)
        path.write_text(json.dumps(shard), encoding="utf-8")

    def test_check_accepts_conserved_tree(self):
        self.assertEqual(dashboard.check(self.docs), [])

    def test_check_rejects_summary_count(self):
        self.mutate("D1A_idt_header_directory.json",
                    lambda shard: shard["summary"].update(total=9),
                    recompute=False)
        problems = dashboard.check(self.docs)
        self.assertTrue(any("summary.total" in problem for problem in problems))

    def test_check_rejects_lowercase_state(self):
        self.mutate("D1B_idt_mode_geometry.json",
                    lambda shard: shard["items"][0].update(state="located"))
        problems = dashboard.check(self.docs)
        self.assertTrue(any("bad state" in problem for problem in problems))

    def test_check_rejects_bad_evidence(self):
        self.mutate("D1C_idt_init_boundary.json",
                    lambda shard: shard["items"][0].update(evidence=["E12"]))
        problems = dashboard.check(self.docs)
        self.assertTrue(any("bad evidence" in problem for problem in problems))

    def test_check_rejects_denominator_drift(self):
        self.mutate("D2A_dmm_extent_map.json",
                    lambda shard: shard["denominators"].update(extent_headers=99))
        problems = dashboard.check(self.docs)
        self.assertTrue(any("extent_headers" in problem for problem in problems))

    def test_check_rejects_incomplete_complete_set(self):
        self.mutate("D2B_dmm_opengate_budgets.json",
                    lambda shard: shard["items"].pop())
        problems = dashboard.check(self.docs)
        self.assertTrue(any("denominator expects" in problem for problem in problems))

    def test_check_rejects_duplicate_id(self):
        self.mutate("D2C_dmm_handle_abi.json",
                    lambda shard: shard["items"].append(dict(shard["items"][0])))
        problems = dashboard.check(self.docs)
        self.assertTrue(any("duplicate" in problem for problem in problems))

    def test_progress_uses_exact_maturity(self):
        report = dashboard.progress(self.docs)
        self.assertEqual(report["total"], 7)
        self.assertEqual(report["counts"]["LOCATED"], 1)
        self.assertAlmostEqual(report["shards"]["D1A"]["maturity"], 0.25)
        self.assertAlmostEqual(report["maturity"], 0.25 / 7)


class RendererTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.docs = Path(self.temp.name) / "docs"
        write_docs(self.docs)
        self.map = Path(self.temp.name) / "MAP.md"
        self.map.write_text("# Hand-written\n\nKeep this prose.\n", encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_write_is_idempotent_and_preserves_prose(self):
        self.assertTrue(renderer.write_block(self.map, self.docs))
        first = self.map.read_text(encoding="utf-8")
        self.assertIn("Keep this prose.", first)
        self.assertEqual(first.count(renderer.BEGIN), 1)
        self.assertEqual(first.count(renderer.END), 1)
        self.assertFalse(renderer.write_block(self.map, self.docs))
        self.assertEqual(self.map.read_text(encoding="utf-8"), first)

    def test_write_replaces_only_the_block(self):
        self.map.write_text(
            "# Prose\n\n" + renderer.BEGIN + "\nold\n" + renderer.END + "\n\nAfter.\n",
            encoding="utf-8")
        self.assertTrue(renderer.write_block(self.map, self.docs))
        text = self.map.read_text(encoding="utf-8")
        self.assertNotIn("old", text)
        self.assertTrue(text.startswith("# Prose"))
        self.assertTrue(text.rstrip().endswith("After."))

    def test_single_marker_is_an_error(self):
        self.map.write_text(renderer.BEGIN + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            renderer.write_block(self.map, self.docs)


class ParserTests(unittest.TestCase):
    def test_parse_idt_directory(self):
        raw = bytearray(256)
        struct.pack_into("<I", raw, 0x18, 256)
        struct.pack_into("<I", raw, 0x1C, 0xC0)
        struct.pack_into("<I", raw, 0xC0, 0x80)
        parsed = indexer.parse_idt(bytes(raw), expected_size=256)
        self.assertEqual(parsed["directory_entries"], 16)
        self.assertEqual(parsed["directory_used"], 1)
        self.assertEqual(parsed["first_section"], 0x80)

    def test_parse_idt_rejects_wrong_size(self):
        with self.assertRaises(indexer.IdentityError):
            indexer.parse_idt(bytes(256), expected_size=128)

    def test_parse_dmm_units(self):
        parts = [struct.pack("<II", 0x280, 0),
                 struct.pack("<I", 0x35D), struct.pack("<I", 0xFFFFFFFF),
                 struct.pack("<II", 0x274, 0),
                 struct.pack("<II", 0x32E, 0x333),
                 struct.pack("<I", 0xFFFFFFFF),
                 struct.pack("<II", 0xFFFFFFFF, 0)]
        raw = b"".join(parts) + b"for test"
        parsed = indexer.parse_dmm(raw, expected_size=len(raw),
                                   unit_table_offset=0, expected_units=2)
        self.assertEqual(parsed["unit_rows"], 2)
        self.assertEqual(parsed["multi_extent_units"], 1)
        self.assertEqual(parsed["units"][0x274]["extents"], [0x32E, 0x333])
        self.assertEqual(parsed["trailer"], "for test")

    def test_parse_dmm_rejects_wrong_row_count(self):
        raw = (struct.pack("<II", 0x280, 0) + struct.pack("<I", 0x35D)
               + struct.pack("<I", 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, 0)
               + b"for test")
        with self.assertRaises(indexer.IdentityError):
            indexer.parse_dmm(raw, expected_size=len(raw),
                              unit_table_offset=0, expected_units=3)

    def test_parse_dmm_rejects_missing_trailer(self):
        raw = struct.pack("<II", 0x280, 0) + struct.pack("<I", 0xFFFFFFFF)
        with self.assertRaises(indexer.IdentityError):
            indexer.parse_dmm(raw, expected_size=len(raw),
                              unit_table_offset=0, expected_units=1)


if __name__ == "__main__":
    unittest.main()
