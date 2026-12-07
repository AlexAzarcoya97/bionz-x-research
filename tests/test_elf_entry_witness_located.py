"""Tests for ``elf_entry_witness_located`` (E2757): located internal function rows.

``TrackedLedger`` checks the committed ledgers and shards (no firmware needed).
``Pins`` checks that a changed ledger is refused. ``WithDatabase`` needs an indexer build
(``LIBMPR_MAP_DB`` / ``LIBOBJ_MAP_DB``, as ``test_libmpr_tail_witnesses``): it takes the
E2757 counts back out of a copy of the map, applies again, and compares bytes; with the
updater tree present it also re-runs the scan and compares the ledger byte for byte.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    from tools.research import elf_entry_witness_located as ew  # noqa: E402
    from tools.research import elf_leaf_specs as specs  # noqa: E402
    HAVE_TOOLS = True
except ImportError:  # pragma: no cover - capstone/unicorn missing
    HAVE_TOOLS = False

MAPS = {"libmpr": ROOT / "docs/libmpr-map", "libobj": ROOT / "docs/libobj-map"}
EXPECTED = {
    "libmpr": {"shard": "M9R", "located": 10906, "unmapped_before": 27141,
               "by_witness": {"bl": 5774, "ptr": 4313, "tail": 474, "call": 345},
               "kept": {"already-cited": 9631, "no-entry-witness": 6604}},
    "libobj": {"shard": "O9R", "located": 17672, "unmapped_before": 41393,
               "by_witness": {"bl": 6846, "ptr": 9133, "tail": 800, "call": 893},
               "kept": {"already-cited": 12626, "no-entry-witness": 11095}},
}
DATABASES = {"libmpr": os.environ.get("LIBMPR_MAP_DB"), "libobj": os.environ.get("LIBOBJ_MAP_DB")}


def read(library):
    texts = (MAPS[library] / "entry-witness-located.jsonl").read_text(encoding="utf-8").splitlines()
    return json.loads(texts[0]), [json.loads(t) for t in texts[1:] if t.strip()]


def shard(library):
    name = "M9R_residue.json" if library == "libmpr" else "O9R_residue.json"
    return json.loads((MAPS[library] / "shards" / name).read_text(encoding="utf-8"))


@unittest.skipUnless(HAVE_TOOLS, "research tool dependencies not installed")
class TrackedLedger(unittest.TestCase):
    def test_header_and_lines(self):
        for library, want in EXPECTED.items():
            with self.subTest(library=library):
                header, lines = read(library)
                self.assertEqual(dict(ew.check_lines(header, lines)), {want["shard"]: want["located"]})
                self.assertEqual(header["by_witness"], want["by_witness"])
                self.assertEqual(header["kept_unmapped"], want["kept"])
                self.assertEqual(header["unmapped_before"], want["unmapped_before"])
                self.assertEqual(want["located"] + sum(want["kept"].values()), want["unmapped_before"])
                self.assertTrue(all(line[1].split()[0] in ew.KINDS for line in lines))

    def test_pinned_and_counted(self):
        for library, want in EXPECTED.items():
            with self.subTest(library=library):
                self.assertEqual(dict(specs.entry_witness_rows(MAPS[library])),
                                 {want["shard"]: want["located"]})

    def test_no_row_is_graded_twice(self):
        for library in EXPECTED:
            with self.subTest(library=library):
                _header, lines = read(library)
                ours = {line[0] for line in lines}
                earlier = {record["va"] for record in specs.internal_rows_of(MAPS[library])}
                earlier |= {line[0] for line in json.loads("[" + ",".join(
                    t for t in (MAPS[library] / specs.TAIL_WITNESS_LEDGER).read_text(
                        encoding="utf-8").splitlines() if t.strip()) + "]")}
                self.assertFalse(ours & earlier)

    def test_function_block_moves_only_unmapped_to_located(self):
        """Against the base commit's counts: exactly the ledger's rows move, nothing else."""
        base = {"libmpr": {"unmapped": 27141, "located": 148, "decompiled": 6647, "spec_ready": 912},
                "libobj": {"unmapped": 41393, "located": 354, "decompiled": 14515, "spec_ready": 2730}}
        for library, want in EXPECTED.items():
            with self.subTest(library=library):
                block = shard(library)["functions"]
                b = base[library]
                self.assertEqual(block["unmapped"], b["unmapped"] - want["located"])
                self.assertEqual(block["located"], b["located"] + want["located"])
                self.assertEqual((block["decompiled"], block["spec_ready"]),
                                 (b["decompiled"], b["spec_ready"]))


@unittest.skipUnless(HAVE_TOOLS, "research tool dependencies not installed")
class Pins(unittest.TestCase):
    def test_changed_ledger_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = MAPS["libmpr"] / specs.ENTRY_WITNESS_LEDGER
            text = src.read_text(encoding="utf-8")
            (Path(tmp) / specs.ENTRY_WITNESS_LEDGER).write_text(text.replace('"bl ', '"call ', 1),
                                                               encoding="utf-8", newline="\n")
            with self.assertRaises(SystemExit):
                specs.entry_witness_rows(Path(tmp))

    def test_structure_rules(self):
        header, lines = read("libmpr")
        with self.assertRaises(ValueError):
            ew.check_lines(header, [lines[1], lines[0]] + lines[2:])
        with self.assertRaises(ValueError):
            ew.check_lines(header, [[lines[0][0], "jmp 0x1", lines[0][2]]] + lines[1:])
        with self.assertRaises(ValueError):
            ew.check_lines(header, lines[:-1])


def _unapply(map_dir: Path, library: str) -> None:
    name = "M9R_residue.json" if library == "libmpr" else "O9R_residue.json"
    path = map_dir / "shards" / name
    data = json.loads(path.read_text(encoding="utf-8"))
    n = EXPECTED[library]["located"]
    data["functions"]["unmapped"] += n
    data["functions"]["located"] -= n
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


@unittest.skipUnless(HAVE_TOOLS, "research tool dependencies not installed")
class WithDatabase(unittest.TestCase):
    def test_apply_round_trip(self):
        for library in EXPECTED:
            db = DATABASES[library]
            if not db:
                continue
            with self.subTest(library=library), tempfile.TemporaryDirectory() as tmp:
                dst = Path(tmp) / "map"
                shutil.copytree(MAPS[library], dst)
                _unapply(dst, library)
                with self.assertRaises(SystemExit):
                    ew.check(dst, Path(db))
                self.assertEqual(ew.apply(dst, Path(db)), {EXPECTED[library]["shard"]: EXPECTED[library]["located"]})
                self.assertEqual(ew.apply(dst, Path(db)), {EXPECTED[library]["shard"]: 0})
                for path in sorted((MAPS[library] / "shards").glob("*.json")):
                    self.assertEqual(json.loads((dst / "shards" / path.name).read_text(encoding="utf-8")),
                                     json.loads(path.read_text(encoding="utf-8")), path.name)

    @unittest.skipUnless(ew.DEV.is_dir() if HAVE_TOOLS else False, "needs the updater tree")
    def test_scan_reproduces_the_ledgers(self):
        for library in EXPECTED:
            db = DATABASES[library]
            if not db:
                continue
            with self.subTest(library=library):
                header, _lines = read(library)
                result = ew.scan(library, ew.DEV, Path(db), header["base_revision"], 4, ROOT)
                self.assertEqual(ew.ledger_text(result),
                                 (MAPS[library] / specs.ENTRY_WITNESS_LEDGER).read_text(
                                     encoding="utf-8").replace("\r\n", "\n"))


if __name__ == "__main__":
    unittest.main()
