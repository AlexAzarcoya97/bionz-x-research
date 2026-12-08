#!/usr/bin/env python3
"""E2757/E2758: LOCATED for the internal function rows with a verified entry witness (libmpr.so, libObj.so).

E2751 (``elf_linked_specs``) and E2753/E2754 (``libmpr_tail_witnesses``) examined every
internal (``.ARM.exidx``-only) function row of libmpr.so and libObj.so. A row needed an
*entry witness* to be examined at all, and was then graded DECOMPILED or SPEC_READY only
if its replays came out clean. Rows whose replays did not come out clean were left
``unmapped``, with their witness, even though code demonstrably enters them.

This tool grades exactly those rows one level, ``unmapped -> located``, on the witness
alone. It is the function-row analogue of E2742's tag rule (a verified code reference):

* ``bl <site>``: E2745's direct-``BL`` closure (``elf_leaf_specs.closure_with_pool``);
* ``ptr <place>``: E2751's ``R_ARM_RELATIVE`` Thumb pointer (``pointer_witnesses``),
  which for a place inside ``.text`` requires an ``LDR rX, [pc, #imm]`` that loads it;
* ``tail <site>`` / ``call <site>``: E2753's closure (``witness_closure``).

The three witness sources are reused unchanged. The first in that order is recorded, and
every recorded site is checked again on its own (``bl``/``b`` decode to the row start, or
the relocated word's value is the row start with bit 0 set). The row set is the shard's
``unmapped`` rows (all unnamed rows minus the E2745, E2751 and E2753 rows); rows with an
address cited in repository text are left out exactly as in E2751/E2753. No row is raised
above ``located``, and no row that is already graded changes.

**E2758** (``--record E2758``) runs the same rule over the rows E2757 left ``unmapped``,
with one change: the cited set counts only repository text that names the library
(``libmpr`` / ``libobj``, any case), plus the hand-written ledgers of its own map directory.
E2751's cited set takes every number of every tracked text file, which by now includes
tens of thousands of addresses of other binaries that happen to fall inside ``.text``.
E2758 has its own ledger (``entry-witness-located-cited.jsonl``), counted after E2757's.

Commands: ``scan`` (write the ledger), ``verify`` (re-run and compare), ``apply``
(``unmapped -> located`` by the ledger's counts, idempotent), ``check``. Offline only.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from tools.research import elf_leaf_specs as specs
from tools.research import elf_linked_specs as linked
from tools.research import libmpr_tail_witnesses as tailw

EVIDENCE = "E2757"
RECORDS = ("E2757", "E2758")
SCHEMA = "elf-entry-witness-located-v1"
LEDGER = specs.ENTRY_WITNESS_LEDGER
#: E2758: a text file is a citation source for a library only when it names the library.
LIBRARY_NAME = {"libmpr": re.compile(r"libmpr", re.I), "libobj": re.compile(r"libobj", re.I)}
KINDS = ("bl", "ptr", "tail", "call")
ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev"
RULE = ("An unmapped internal function row becomes located when code is shown to enter it at "
        "its start: a direct BL (E2745), a relocated Thumb pointer, loaded by code when it is "
        "a .text literal (E2751), or a Thumb B/B.W or BL from an admitted row (E2753). Rows "
        "cited in repository text are left out as in E2751. Nothing is raised above located.")
RULE_E2758 = ("E2757's rule over the rows E2757 left unmapped, with the cited set narrowed to "
              "tracked repository text that names the library (outside the generated map "
              "directories) and the library's own hand-written map ledgers.")


def ledger_name(record: str) -> str:
    return specs.ENTRY_WITNESS_LEDGERS[record][0]


def lf_sha256(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode()).hexdigest()


def graded_rows(image, index, map_dir: Path, record: str = EVIDENCE) -> set[int]:
    """Addresses of the internal rows already graded by E2745, E2751 and E2753/E2754.

    For E2758 the E2757 rows are graded as well.
    """
    done = {int(record["va"], 16) for record in specs.internal_rows_of(map_dir)}
    if (Path(map_dir) / linked.INTERNAL_INDEX).is_file():
        _index, lines = linked.read_internal_ledger(map_dir)
        done |= {int(line[0], 16) for line in lines}
    if (Path(map_dir) / specs.TAIL_WITNESS_LEDGER).is_file():
        specs.tail_witness_rows(map_dir)            # hash check
        done |= {int(line[0], 16) for line in tailw.read_ledger(map_dir)}
    if record == "E2758":
        specs.entry_witness_record_rows(map_dir, "E2757")   # hash check
        done |= {int(line[0], 16) for line in read_ledger(map_dir, "E2757")[1]}
    return done


def unmapped_rows(index, map_dir: Path, record: str = EVIDENCE) -> dict[int, str]:
    """``va -> shard`` of the rows the shards hold as ``unmapped``; must match their counts.

    After ``apply`` the shards hold this record's rows (and those of the records after it,
    once applied) as ``located``. The shard count may therefore be the derived count, or
    that minus the ledger rows of this record, of this and the next record, and so on.
    """
    done = graded_rows(None, index, map_dir, record)
    rows = {va: index.domain(va) for va in index.starts if index.internal(va) and va not in done}
    derived = Counter(rows.values())
    accepted = [Counter(derived)]
    for name in RECORDS[RECORDS.index(record):]:       # this record and the ones after it
        if not (Path(map_dir) / ledger_name(name)).is_file():
            break
        accepted.append(accepted[-1] - Counter(line[2] for line in read_ledger(map_dir, name)[1]))
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain, have = shard["domain"], shard["functions"]["unmapped"]
        if all(have != step[domain] for step in accepted):
            raise SystemExit(f"{domain}: {have} unmapped rows in the shard, "
                             f"{derived[domain]} derived")
    return rows


def check_witness(image, elf, va: int, witness: str) -> None:
    """Fail closed unless the recorded witness enters ``va``."""
    kind, _, where = witness.partition(" ")
    at = int(where, 16)
    if kind in ("bl", "call"):
        tailw.check_site(image, "call", at, va)
    elif kind == "tail":
        tailw.check_site(image, "tail", at, va)
    elif kind == "ptr":
        if at not in elf.place_set or elf._word(at) != (va | 1):
            raise SystemExit(f"{va:#010x}: {at:#010x} is not a relocated Thumb pointer to it")
    else:
        raise SystemExit(f"{va:#010x}: unknown witness {witness!r}")


def library_cited(root: Path, base_rev: str, library: str, low: int, high: int) -> dict:
    """E2758's cited set: tracked text naming the library, outside the generated maps."""
    commit, names, texts = tracked_named_texts(root, base_rev)
    naming = [text for name, text in zip(names, texts)
              if LIBRARY_NAME[library].search(name) or LIBRARY_NAME[library].search(text)]
    return {"base_revision": commit, "text_files": len(texts), "naming_files": len(naming),
            "addresses": specs.cited_code_addresses(naming, low, high)}


def tracked_named_texts(root: Path, revision: str) -> tuple[str, list[str], list[str]]:
    """``(commit, names, texts)`` as ``linked.tracked_texts_outside``, keeping the names."""
    import subprocess
    from tools.research import avcam_leaf_specs as avcam
    git = ["git", "-C", str(root)]
    commit = subprocess.run([*git, "rev-parse", revision], capture_output=True, check=True,
                            text=True).stdout.strip()
    listing = subprocess.run([*git, "ls-tree", "-r", "-z", "--name-only", commit],
                             capture_output=True, check=True).stdout.split(b"\0")
    names = [raw.decode("utf-8") for raw in listing if raw]
    names = [name for name in names if Path(name).suffix.lower() in avcam._TEXT_SUFFIXES
             and not name.startswith(linked.GENERATED_MAP_DIRS)]
    request = "".join(f"{commit}:{name}\n" for name in names).encode("utf-8")
    stream = subprocess.run([*git, "cat-file", "--batch"], input=request, capture_output=True,
                            check=True).stdout
    texts, position = [], 0
    for name in names:
        end = stream.index(b"\n", position)
        header = stream[position:end].split()
        if len(header) != 3 or header[1] != b"blob":
            raise SystemExit(f"cannot read {name} at {commit}")
        size = int(header[2])
        texts.append(stream[end + 1:end + 1 + size].decode("utf-8", errors="replace"))
        position = end + 1 + size + 1
    return commit, names, texts


def scan(library: str, tree: Path, database: Path, base_rev: str, jobs: int,
         root: Path, map_dir: Path | None = None, record: str = EVIDENCE) -> dict:
    lib = specs.LIBRARIES[library]
    map_dir = Path(map_dir or lib.map_dir)
    image = linked.LinkedImage(tree, linked.TARGETS[library])
    if image.target.sha256 != lib.image_sha256:
        raise SystemExit("target image is not the mapped library")
    index = specs.RowIndex(lib, image.target.data, database)
    rows = unmapped_rows(index, map_dir, record)

    maps = linked._witness_maps(lib, image, index, database, jobs)
    bl, pointers, loads, _failures = maps
    found, closure = tailw.witness_closure(tree, database, jobs, library, maps=maps)
    if record == "E2758":
        cited = library_cited(root, base_rev, library, index.text_low, index.text_high)
    else:
        cited = linked.internal_cited(root, base_rev, index.text_low, index.text_high)
    _files, hand = tailw.hand_ledger_cited(root, base_rev, Path(lib.map_dir).as_posix(),
                                          index.text_low, index.text_high)
    addresses = sorted(set(cited["addresses"]) | set(hand))

    elf = specs.ElfImage(image.target.data)
    elf.place_set = set(elf.relative_places)
    lines, kept = [], Counter()
    for va in sorted(rows):
        if specs.range_cited(addresses, va, va + index.extent(va)):
            kept["already-cited"] += 1
            continue
        witness = bl.get(va) or pointers.get(va) or (
            tailw.witness_text(found[va]) if va in found else None)
        if witness is None:
            kept["no-entry-witness"] += 1
            continue
        kind, _, where = witness.partition(" ")
        if kind == "ptr" and index.text_low <= int(where, 16) < index.text_high and va not in loads:
            raise SystemExit(f"{va:#010x}: .text pointer without its literal load")
        check_witness(image, elf, va, witness)
        lines.append([f"{va:#010x}", witness, rows[va]])
    by_kind = Counter(line[1].split()[0] for line in lines)
    header = {
        "record": "header", "schema": SCHEMA, "evidence": record, "library": library,
        "image_sha256": lib.image_sha256, "base_revision": base_rev,
        "rule": RULE_E2758 if record == "E2758" else RULE,
        "unmapped_before": len(rows),
        "located": len(lines),
        "by_shard": dict(sorted(Counter(line[2] for line in lines).items())),
        "by_witness": {k: by_kind[k] for k in KINDS if by_kind[k]},
        "kept_unmapped": dict(sorted(kept.items())),
        "cited_addresses": len(addresses),
        "pointers_in_text_loaded": sum(1 for line in lines if line[1].startswith("ptr ")
                                       and index.text_low <= int(line[1][4:], 16) < index.text_high),
        "closure_levels": len(closure["levels"]),
    }
    if record == "E2758":
        header["cited_text_files"] = {"tracked": cited["text_files"],
                                      "naming_the_library": cited["naming_files"]}
    return {"header": header, "lines": lines}


def ledger_text(result: dict) -> str:
    out = [json.dumps(result["header"], sort_keys=True, separators=(",", ":"))]
    out += [json.dumps(line, separators=(",", ":")) for line in result["lines"]]
    return "\n".join(out) + "\n"


def read_ledger(map_dir: Path, record: str = EVIDENCE) -> tuple[dict, list[list]]:
    texts = (Path(map_dir) / ledger_name(record)).read_text(encoding="utf-8").splitlines()
    return json.loads(texts[0]), [json.loads(t) for t in texts[1:] if t.strip()]


def check_lines(header: dict, lines: list[list], record: str = EVIDENCE) -> Counter:
    """Structural rules of the ledger (no firmware needed); returns rows per shard."""
    if header.get("schema") != SCHEMA or header.get("evidence") != record:
        raise ValueError(f"not an {record} ledger")
    shards: Counter = Counter()
    last = -1
    for line in lines:
        if len(line) != 3:
            raise ValueError(f"{line[:1]}: expected [va, witness, shard]")
        va, witness, shard = line
        address = int(va, 16)
        if address & 1 or address <= last:
            raise ValueError(f"{va}: addresses must be even, unique and ascending")
        last = address
        kind, _, where = witness.partition(" ")
        if kind not in KINDS or not where.startswith("0x"):
            raise ValueError(f"{va}: witness must be bl, ptr, tail or call with an address")
        shards[shard] += 1
    if header["located"] != len(lines) or dict(sorted(shards.items())) != header["by_shard"]:
        raise ValueError("header counts differ from the lines")
    return shards


def _before(map_dir: Path, database: Path, record: str = EVIDENCE) -> Counter:
    """``unmapped`` per shard before this record: unnamed - E2745 - E2751 - E2753 rows
    (and, for E2758, the E2757 rows)."""
    table = specs.function_rows(database)
    unnamed = Counter(domain for name, domain in table.values() if name is None)
    e2745 = Counter(record["shard"] for record in specs.internal_rows_of(map_dir))
    before = unnamed - e2745 - specs.linked_internal_rows(map_dir) - specs.tail_witness_rows(map_dir)
    if record == "E2758":
        before -= specs.entry_witness_record_rows(map_dir, "E2757")
    return before


def _later_rows(map_dir: Path, record: str) -> Counter:
    """Rows of the entry-witness records after ``record`` (E2758 after E2757), pinned."""
    later: Counter = Counter()
    for name in RECORDS[RECORDS.index(record) + 1:]:
        later += specs.entry_witness_record_rows(map_dir, name)
    return later


def apply(map_dir: Path, database: Path, record: str = EVIDENCE) -> dict[str, int]:
    """Count the ledger's rows out of ``unmapped`` into ``located``. Idempotent.

    Before: ``unmapped == unnamed - E2745 - E2751 - E2753 rows`` (and, for E2758, minus the
    E2757 rows); after: that minus the rows of this ledger, or also minus the rows of the
    records after it once they are applied. Any other value is refused.
    """
    header, lines = read_ledger(map_dir, record)
    graded = check_lines(header, lines, record)
    specs.entry_witness_record_rows(map_dir, record)     # hash check
    table = specs.function_rows(database)
    for va, _witness, shard in lines:
        name, domain = table.get(int(va, 16), ("?", None))
        if name is not None or domain != shard:
            raise SystemExit(f"{va}: not an unnamed function row of {shard}")
    before = _before(map_dir, database, record)
    report: dict[str, int] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        raw = path.read_text(encoding="utf-8")
        shard = json.loads(raw)
        domain = shard["domain"]
        if domain not in graded:
            continue
        block = shard["functions"]
        after = before[domain] - graded[domain]
        if block["unmapped"] in (after, after - _later_rows(map_dir, record)[domain]):
            report[domain] = 0
            continue
        if block["unmapped"] != before[domain]:
            raise SystemExit(f"{domain}: {block['unmapped']} unmapped rows, expected "
                             f"{before[domain]} (before) or {after} (after)")
        block["unmapped"] -= graded[domain]
        block["located"] += graded[domain]
        path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8", newline="\n")
        report[domain] = graded[domain]
    return report


def check(map_dir: Path, database: Path, record: str = EVIDENCE) -> dict[str, int]:
    header, lines = read_ledger(map_dir, record)
    graded = check_lines(header, lines, record)
    specs.entry_witness_record_rows(map_dir, record)     # hash check
    before = _before(map_dir, database, record)
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        after = before[domain] - graded[domain]
        if graded[domain] and shard["functions"]["unmapped"] not in (
                after, after - _later_rows(map_dir, record)[domain]):
            raise SystemExit(f"{domain}: unmapped {shard['functions']['unmapped']}, "
                             f"expected {after}")
    return dict(sorted(graded.items()))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=("scan", "verify", "apply", "check"))
    ap.add_argument("library", choices=sorted(specs.LIBRARIES))
    ap.add_argument("--tree", type=Path, default=DEV)
    ap.add_argument("--db", type=Path, required=True)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--base-rev")
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--map", type=Path)
    ap.add_argument("--record", choices=RECORDS, default=EVIDENCE)
    a = ap.parse_args(argv)
    map_dir = Path(a.map or specs.LIBRARIES[a.library].map_dir)
    path = map_dir / ledger_name(a.record)
    if a.command in ("scan", "verify"):
        if a.tree is None:
            raise SystemExit("--tree is required")
        base_rev = a.base_rev or (read_ledger(map_dir, a.record)[0]["base_revision"]
                                  if a.command == "verify" else None)
        if base_rev is None:
            raise SystemExit("scan needs --base-rev")
        result = scan(a.library, a.tree, a.db, base_rev, a.jobs, a.root, map_dir, a.record)
        text = ledger_text(result)
        print(json.dumps(result["header"], indent=1, sort_keys=True))
        if a.command == "scan":
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {path} sha256 {hashlib.sha256(text.encode()).hexdigest()}")
            return 0
        same = text == path.read_text(encoding="utf-8").replace("\r\n", "\n")
        print("verify: ledger reproduced" if same else "verify: ledger DIFFERS")
        return 0 if same else 1
    if a.command == "apply":
        print(json.dumps(apply(map_dir, a.db, a.record)))
    else:
        print(json.dumps(check(map_dir, a.db, a.record)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
