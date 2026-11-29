#!/usr/bin/env python3
"""Prove complete local contracts of exported Thumb-2 leaf functions of an ELF32 ARM shared object.

This is a thin adapter: ``thumb_leaf_contract`` derives the contract of one
Thumb-2 leaf and ``thumb_leaf_replay`` replays it against the original bytes,
exactly as ``avcam_leaf_specs`` does for ``av-cam.bin`` (E1966). What changes is
where the bytes and the entries come from:

* **Image.** Every ``PT_LOAD`` segment is mapped at its link-time ``p_vaddr``
  (load base 0); only the file-backed part (``p_filesz``) can be read, so a
  read of ``.bss`` or of a gap between segments is a rejection.
* **Entries.** The exported ``STT_FUNC`` symbols of ``.dynsym``, read with the
  maps' own parser (``libmpr_image.parse_dynsym``) and deduplicated by name as
  the maps' indexers do. ``st_value`` must have bit 0 set (Thumb); the entry is
  ``st_value & ~1`` and the decode bound is ``st_size``. The export itself is
  the entry witness, so no call site is needed.

Two rules are added because a shared object is relocated when it is loaded and
the contract is stated at load base 0:

* ``load-base-dependent``: the body reads PC as a value (``adr`` or a register
  operand ``pc``) other than through a PC-relative literal load; such a value
  differs at every load base.
* ``relocated-code`` / ``relocated-literal``: a dynamic relocation (``DT_REL``,
  ``DT_RELA`` or ``DT_JMPREL`` table, read through ``PT_DYNAMIC``) writes into
  a decoded instruction or a literal word. Both libraries carry ``DT_TEXTREL``,
  so a literal word in the code segment can be rewritten by the loader.
  A literal must also lie in a non-writable segment.

Admission after the proof, as in ``avcam_leaf_specs select``: the contract line
is at most 480 characters and carries no raw carry or overflow term; and every
export item at the address is ``LOCATED`` in the map's shards (an item in any
other state is never changed).

Commands::

    python -m tools.research.elf_leaf_specs scan   <libmpr|libobj> <image.so> --out <dir>
    python -m tools.research.elf_leaf_specs ledger <libmpr|libobj> <dir>/leaf_scan.json
    python -m tools.research.elf_leaf_specs apply  <libmpr|libobj> [--db <indexer sqlite>]
    python -m tools.research.elf_leaf_specs verify <libmpr|libobj> <image.so> [--db <sqlite>]

``scan`` writes only under ``--out``. ``ledger`` writes
``docs/<lib>-map/leaf-functions.jsonl``. ``apply`` moves the ledger's export
items ``LOCATED -> SPEC_READY`` and, with ``--db``, the matching function rows
of the shard totals. ``verify`` re-derives and replays every ledger row.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
import struct

try:  # imported as tools.research.elf_leaf_specs
    from tools.research import libmpr_image as img
    from tools.research import thumb_leaf_contract as leaf
    from tools.research import thumb_leaf_replay as replay
except ImportError:  # imported with tools/research on sys.path
    import libmpr_image as img  # type: ignore
    import thumb_leaf_contract as leaf  # type: ignore
    import thumb_leaf_replay as replay  # type: ignore

EVIDENCE = "E2743"
STATE = "SPEC_READY"
RANDOM_CASES = 64
MAX_CONTRACT = 480
#: Same exclusion as ``avcam_leaf_specs.RAW_FLAG_TERMS``.
RAW_FLAG_TERMS = ("cadd(", "vadd(", "_carry(")
METHOD = ("recursive-descent decode from the exported entry, symbolic execution of every path, "
          "Unicorn replay of the original bytes on path, boundary, alias and random inputs")

PT_LOAD = 1
PT_DYNAMIC = 2
PF_X, PF_W = 1, 2
DT_NULL, DT_PLTRELSZ, DT_RELA, DT_RELASZ, DT_RELAENT = 0, 2, 7, 8, 9
DT_REL, DT_RELSZ, DT_RELENT, DT_PLTREL, DT_TEXTREL, DT_JMPREL, DT_FLAGS = 17, 18, 19, 20, 22, 23, 30
DF_TEXTREL = 4


@dataclass(frozen=True)
class Library:
    name: str
    image_sha256: str
    map_dir: Path
    database: str

    @property
    def ledger(self) -> Path:
        return self.map_dir / "leaf-functions.jsonl"


LIBRARIES = {
    "libmpr": Library("libmpr", "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12",
                      Path("docs/libmpr-map"), "libmpr_map.sqlite"),
    "libobj": Library("libobj", "60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1",
                      Path("docs/libobj-map"), "libobj_map.sqlite"),
}


# --------------------------------------------------------------------------
# ELF image: PT_LOAD segments at their link-time addresses, dynamic relocations.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Segment:
    index: int
    vaddr: int
    filesz: int
    memsz: int
    flags: int
    data: bytes

    @property
    def label(self) -> str:
        perms = ("r" if self.flags & 4 else "-") + ("w" if self.flags & PF_W else "-") + \
            ("x" if self.flags & PF_X else "-")
        return f"PT_LOAD[{self.index}] {perms}"


class ElfImage(leaf.CodeImage):
    """The file-backed bytes of every ``PT_LOAD`` segment at load base 0.

    Only ``read`` is used by the contract engine and the replay, so this
    subclass replaces the single flat buffer of ``CodeImage`` with segments.
    """

    def __init__(self, data: bytes) -> None:
        if data[:4] != img.ELF_MAGIC or data[4] != 1 or data[5] != 1:
            raise ValueError("not an ELF32 little-endian file")
        if struct.unpack_from("<H", data, 18)[0] != 40:
            raise ValueError("not an ARM ELF file")
        phoff, = struct.unpack_from("<I", data, 28)
        phentsize, phnum = struct.unpack_from("<HH", data, 42)
        self.segments: list[Segment] = []
        self.dynamic: tuple[int, int] | None = None
        loads = 0
        for number in range(phnum):
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = \
                struct.unpack_from("<8I", data, phoff + number * phentsize)
            if p_type == PT_LOAD:
                if p_offset + p_filesz > len(data):
                    raise ValueError(f"PT_LOAD[{loads}] extends past the file")
                self.segments.append(Segment(loads, p_vaddr, p_filesz, p_memsz, p_flags,
                                             data[p_offset:p_offset + p_filesz]))
                loads += 1
            elif p_type == PT_DYNAMIC:
                self.dynamic = (p_vaddr, p_filesz)
        if not self.segments:
            raise ValueError("no PT_LOAD segment")
        self.data = b""
        self.base = 0
        self.end = max(seg.vaddr + seg.memsz for seg in self.segments)
        self.text_relocations = False
        self.relocations = self._relocation_targets()

    def segment(self, address: int, size: int = 1) -> Segment | None:
        """The segment whose file-backed bytes hold ``[address, address + size)``."""
        for seg in self.segments:
            if seg.vaddr <= address and address + size <= seg.vaddr + seg.filesz:
                return seg
        return None

    def read(self, address: int, size: int) -> bytes:
        seg = self.segment(address, size)
        if seg is None:
            raise leaf.Reject("outside-image", f"{address:#x}+{size}")
        offset = address - seg.vaddr
        return seg.data[offset:offset + size]

    def _word(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def _relocation_targets(self) -> frozenset[int]:
        """Every byte address a dynamic relocation writes (4 bytes per entry)."""
        if self.dynamic is None:
            return frozenset()
        tags: dict[int, int] = {}
        vaddr, size = self.dynamic
        for offset in range(0, size - 7, 8):
            tag, value = struct.unpack("<II", self.read(vaddr + offset, 8))
            if tag == DT_NULL:
                break
            tags.setdefault(tag, value)
        self.text_relocations = DT_TEXTREL in tags or bool(tags.get(DT_FLAGS, 0) & DF_TEXTREL)
        tables = []
        if DT_REL in tags:
            tables.append((tags[DT_REL], tags.get(DT_RELSZ, 0), tags.get(DT_RELENT, 8)))
        if DT_RELA in tags:
            tables.append((tags[DT_RELA], tags.get(DT_RELASZ, 0), tags.get(DT_RELAENT, 12)))
        if DT_JMPREL in tags:
            entry = 12 if tags.get(DT_PLTREL) == DT_RELA else 8
            tables.append((tags[DT_JMPREL], tags.get(DT_PLTRELSZ, 0), entry))
        targets: set[int] = set()
        for start, length, entry in tables:
            if entry <= 0 or length % entry:
                raise ValueError(f"malformed relocation table at {start:#x}")
            for position in range(start, start + length, entry):
                place = self._word(position)
                targets.update(range(place, place + 4))
        return frozenset(targets)

    def relocated(self, address: int, size: int) -> bool:
        return any(address + index in self.relocations for index in range(size))


@dataclass(frozen=True)
class Entry:
    va: int
    size: int
    thumb: bool
    symbols: tuple[str, ...]


def exported_entries(data: bytes) -> list[Entry]:
    """One entry per distinct exported address, symbols in ``.dynsym`` order.

    Exports are read and deduplicated by name exactly as the maps' indexers do.
    """
    sections = img.parse_sections(data)
    exports, _imports = img.parse_dynsym(data, sections)
    seen: set[str] = set()
    by_address: dict[int, list] = {}
    for sym in exports:
        if sym.name in seen:
            continue
        seen.add(sym.name)
        by_address.setdefault(sym.value & ~1, []).append(sym)
    entries = []
    for va, syms in sorted(by_address.items()):
        sizes = {sym.size for sym in syms}
        entries.append(Entry(va, sizes.pop() if len(sizes) == 1 else -1,
                             all(sym.value & 1 for sym in syms),
                             tuple(sym.name for sym in syms)))
    return entries


def map_states(map_dir: Path) -> dict[str, tuple[str, str]]:
    """``symbol -> (shard, state)`` from the tracked export items."""
    states: dict[str, tuple[str, str]] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        for item in shard["exports"]:
            states[item["symbol"]] = (shard["domain"], item["state"])
    return states


# --------------------------------------------------------------------------
# Examination of one exported address.
# --------------------------------------------------------------------------

def _reads_pc_value(insn: leaf.Insn) -> bool:
    if insn.name == "adr":
        return True
    if leaf._is_return(insn):
        return False
    return any(op[0] == "reg" and op[1] == "pc" for op in insn.ops)


def examine(image: ElfImage, entry: Entry, states: dict[str, tuple[str, str]]) -> dict:
    """Classify one exported address: rejected with a reason, or proven with its record."""
    va = entry.va
    owners = sorted({states.get(name, ("?", "?"))[0] for name in entry.symbols})
    row = {"va": f"{va:#010x}", "symbols": list(entry.symbols), "symbol_size": entry.size,
           "shard": owners[0] if len(owners) == 1 else ",".join(owners),
           "export_states": [states.get(name, ("?", "MISSING"))[1] for name in entry.symbols]}
    try:
        if not entry.thumb:
            raise leaf.Reject("not-thumb")
        if entry.size == -1:
            raise leaf.Reject("symbol-sizes-differ")
        if entry.size == 0:
            raise leaf.Reject("no-symbol-size")
        seg = image.segment(va, 2)
        if seg is None or not seg.flags & PF_X:
            raise leaf.Reject("not-in-executable-segment")
        contract = leaf.derive(image, va, va + entry.size)
        body = contract.body
        for insn in body.insns.values():
            if _reads_pc_value(insn):
                raise leaf.Reject("load-base-dependent", f"{insn.address:#x} {insn.text}")
            if image.relocated(insn.address, insn.size):
                raise leaf.Reject("relocated-code", f"{insn.address:#x}")
        for address, size in contract.literals:
            home = image.segment(address, size)
            if home is None or home.flags & PF_W:
                raise leaf.Reject("literal-outside-read-only-segment", f"{address:#x}")
            if image.relocated(address, size):
                raise leaf.Reject("relocated-literal", f"{address:#x}")
        proof = replay.prove(image, va, va + entry.size, seed=va, random_cases=RANDOM_CASES,
                             contract=contract)
        # Admission comes after the proof so a scan also counts what the method
        # can prove but the ledger must not take.
        if len(proof.text) > MAX_CONTRACT:
            raise leaf.Reject("proven-but-contract-longer-than-480")
        if any(term in proof.text for term in RAW_FLAG_TERMS):
            raise leaf.Reject("proven-but-raw-carry-term")
        if len(owners) != 1 or any(state != "LOCATED" for state in row["export_states"]):
            raise leaf.Reject("proven-but-export-not-located")
    except leaf.Reject as reject:
        row.update(status="rejected", reason=reject.reason, detail=reject.detail)
        return row
    row.update(
        status="proven",
        segment=seg.label,
        body_instruction_count=len(body.insns),
        return_sites=[f"{site:#010x}" for site in body.returns],
        body_sha256=proof.receipt["body_sha256"],
        literal_words=len(contract.literals),
        literal_sha256=proof.receipt["literal_sha256"],
        shape=proof.shape,
        paths=len(contract.paths),
        stack_bytes=contract.stack_bytes,
        contract=proof.text,
        receipt=proof.receipt,
        receipt_sha256=proof.receipt_sha256,
    )
    return row


def load_image(library: Library, path: Path) -> bytes:
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != library.image_sha256:
        raise SystemExit(f"{path} is not the mapped {library.name}.so "
                         f"({library.image_sha256[:12]}...)")
    return data


_WORKER: dict = {}


def _worker_init(name: str, image_path: str, map_dir: str) -> None:
    library = LIBRARIES[name]
    _WORKER["image"] = ElfImage(load_image(library, Path(image_path)))
    _WORKER["states"] = map_states(Path(map_dir))


def _worker(entry: Entry) -> dict:
    return examine(_WORKER["image"], entry, _WORKER["states"])


def scan(library: Library, image_path: Path, out_dir: Path, map_dir: Path, jobs: int) -> dict:
    data = load_image(library, image_path)
    image = ElfImage(data)
    entries = exported_entries(data)
    with ProcessPoolExecutor(max_workers=jobs, initializer=_worker_init,
                             initargs=(library.name, str(image_path), str(map_dir))) as pool:
        rows = list(pool.map(_worker, entries, chunksize=32))
    rows = mark_overlaps(image, rows)
    reasons = Counter(row.get("reason", row["status"]) for row in rows)
    payload = {
        "schema_version": 1,
        "library": library.name,
        "image_sha256": library.image_sha256,
        "load_segments": [{"label": seg.label, "vaddr": f"{seg.vaddr:#010x}",
                           "filesz": seg.filesz, "memsz": seg.memsz} for seg in image.segments],
        "text_relocations": image.text_relocations,
        "relocated_bytes": len(image.relocations),
        "export_symbols": sum(len(entry.symbols) for entry in entries),
        "examined": len(rows),
        "random_cases": RANDOM_CASES,
        "max_contract": MAX_CONTRACT,
        "limits": vars(leaf.Limits()),
        "summary": dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{library.name}_leaf_scan.json"
    path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    payload["path"] = str(path)
    return payload


def mark_overlaps(image: ElfImage, rows: list[dict]) -> list[dict]:
    """Reject every proven row whose decoded body shares a halfword with another one.

    As in ``avcam_leaf_specs verify``: one function row, one body.
    """
    owner: dict[int, list[int]] = {}
    for position, row in enumerate(rows):
        if row["status"] != "proven":
            continue
        va = int(row["va"], 16)
        body = leaf.decode_body(image, va, va + row["symbol_size"])
        for insn in body.insns.values():
            for address in range(insn.address, insn.end, 2):
                owner.setdefault(address, []).append(position)
    shared = {position for owners in owner.values() if len(owners) > 1 for position in owners}
    for position in sorted(shared):
        row = rows[position]
        keep = {key: row[key] for key in ("va", "symbols", "symbol_size", "shard",
                                          "export_states")}
        rows[position] = {**keep, "status": "rejected",
                          "reason": "proven-but-body-overlaps-another-export", "detail": ""}
    return rows


# --------------------------------------------------------------------------
# Ledger.
# --------------------------------------------------------------------------

def ledger_record(row: dict) -> dict:
    """One ledger line with the fields of ``docs/avcam-map/leaf-functions.jsonl``.

    ``index_size`` is the symbol size, ``region`` the load segment, ``origins``
    the source of the entry and ``entry_witness`` the export itself.
    """
    receipt = row["receipt"]
    cases = receipt["cases"]
    proof = (f"{METHOD}; {row['paths']} path(s), all replayed; inputs: "
             + ", ".join(f"{count} {label}" for label, count in cases.items())
             + f"; {receipt['accesses_compared']} memory accesses and every register compared; "
             f"receipt sha256 {row['receipt_sha256']}")
    return {
        "va": row["va"],
        "roles": {"leaf": [EVIDENCE]},
        "shard": row["shard"],
        "index_size": row["symbol_size"],
        "region": row["segment"],
        "origins": ["dynsym-export"],
        "body_instruction_count": row["body_instruction_count"],
        "return_sites": row["return_sites"],
        "body_sha256": row["body_sha256"],
        "literal_sha256": row["literal_sha256"],
        "entry_witness": {"kind": "dynsym-export", "st_value": f"{int(row['va'], 16) | 1:#010x}",
                          "symbols": row["symbols"]},
        "shape": row["shape"],
        "paths": row["paths"],
        "stack_bytes": row["stack_bytes"],
        "contract": row["contract"],
        "proof": [proof],
        "receipt_sha256": row["receipt_sha256"],
        "state": STATE,
    }


def ledger_from_scan(scan_path: Path) -> list[dict]:
    payload = json.loads(Path(scan_path).read_text(encoding="utf-8"))
    return [ledger_record(row) for row in payload["rows"] if row["status"] == "proven"]


def read_ledger(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()]


def write_ledger(path: Path, records: list[dict]) -> None:
    Path(path).write_text("".join(json.dumps(record, separators=(",", ":")) + "\n"
                                  for record in records), encoding="utf-8")


def check_ledger(records: list[dict]) -> Counter:
    """Structural rules that need no firmware; returns the per-shard count."""
    by_shard: Counter = Counter()
    last = -1
    for record in records:
        va = int(record["va"], 16)
        if va & 1 or va <= last:
            raise ValueError(f"{record['va']}: addresses must be even, unique and ascending")
        last = va
        if record["state"] != STATE or record["roles"] != {"leaf": [EVIDENCE]}:
            raise ValueError(f"{record['va']}: unexpected state or role")
        if record["receipt_sha256"] not in record["proof"][0]:
            raise ValueError(f"{record['va']}: the proof does not name its receipt")
        if not record["contract"].isascii() or not record["return_sites"]:
            raise ValueError(f"{record['va']}: malformed contract or return sites")
        if len(record["contract"]) > MAX_CONTRACT or any(
                term in record["contract"] for term in RAW_FLAG_TERMS):
            raise ValueError(f"{record['va']}: contract outside the admission rules")
        witness = record["entry_witness"]
        if witness["kind"] != "dynsym-export" or int(witness["st_value"], 16) != va | 1 \
                or not witness["symbols"]:
            raise ValueError(f"{record['va']}: malformed entry witness")
        by_shard[record["shard"]] += 1
    return by_shard


# --------------------------------------------------------------------------
# Shard updates.
# --------------------------------------------------------------------------

def function_rows(database: Path) -> dict[int, tuple[str | None, str]]:
    connection = sqlite3.connect(f"file:{Path(database).resolve()}?mode=ro", uri=True)
    try:
        return {va: (name, domain) for va, name, domain in
                connection.execute("SELECT vaddr, name, domain FROM functions")}
    finally:
        connection.close()


def function_block_settled(shard: dict) -> bool:
    """Whether the ``located`` rows of this shard's function totals are known row by row.

    The indexer counts one function row per ``.ARM.exidx`` or exported address;
    a row is named when an export sits on it. The located/decompiled split of
    the totals is kept as counts only. It is known row by row when no row is
    decompiled, or when the decompiled count equals the number of addresses
    whose export items are not all ``LOCATED``.
    """
    block = shard["functions"]
    if block["decompiled"] == 0:
        return True
    others = {item["vaddr"] for item in shard["exports"] if item["state"] != "LOCATED"}
    return block["decompiled"] == len(others)


def apply(library: Library, records: list[dict], map_dir: Path,
          database: Path | None) -> dict[str, dict]:
    """Move the ledger's export items and, if their rows are settled, the function totals.

    Returns, per shard, the number of export items and function rows moved and
    the function rows left as they were (with the reason). Idempotent.
    """
    by_address = {record["va"]: record for record in records}
    rows = function_rows(database) if database else None
    report: dict[str, dict] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        settled = function_block_settled(shard)
        moved_items, moved_addresses = 0, set()
        for item in shard["exports"]:
            record = by_address.get(item["vaddr"])
            if record is None or item["symbol"] not in record["entry_witness"]["symbols"]:
                continue
            if record["shard"] != domain:
                raise SystemExit(f"{item['symbol']}: ledger shard {record['shard']} != {domain}")
            if item["state"] == STATE and item["evidence"] == [EVIDENCE]:
                continue
            if item["state"] != "LOCATED":
                raise SystemExit(f"{item['symbol']} is {item['state']}, not LOCATED")
            item["state"] = STATE
            item["evidence"] = [EVIDENCE]
            moved_items += 1
            moved_addresses.add(item["vaddr"])
        entry = {"exports": moved_items, "function_rows": 0, "function_rows_left": 0}
        if moved_addresses:
            if rows is None:
                entry["function_rows_left"] = len(moved_addresses)
                entry["why"] = "no indexer output given"
            elif not settled:
                entry["function_rows_left"] = len(moved_addresses)
                entry["why"] = "located/decompiled split of the function rows is not known row by row"
            else:
                for vaddr in sorted(moved_addresses):
                    name, row_domain = rows.get(int(vaddr, 16), (None, None))
                    symbols = by_address[vaddr]["entry_witness"]["symbols"]
                    if row_domain != domain or name != symbols[0]:
                        raise SystemExit(f"{vaddr}: function row {name!r} in {row_domain} does "
                                         f"not match the export {symbols[0]!r} in {domain}")
                block = shard["functions"]
                count = len(moved_addresses)
                if block["located"] < count:
                    raise SystemExit(f"{domain}: fewer located function rows than proven")
                block["located"] -= count
                block["spec_ready"] += count
                entry["function_rows"] = count
            path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
        report[domain] = entry
    return report


def verify(library: Library, image_path: Path, map_dir: Path, database: Path | None) -> Counter:
    """Re-derive and replay every ledger row; any difference is an error."""
    data = load_image(library, image_path)
    image = ElfImage(data)
    entries = {entry.va: entry for entry in exported_entries(data)}
    records = read_ledger(map_dir / "leaf-functions.jsonl")
    by_shard = check_ledger(records)
    states = map_states(map_dir)
    # The ledger was taken while its exports were LOCATED; replay that view.
    before = {name: (shard, "LOCATED" if state == STATE else state)
              for name, (shard, state) in states.items()}
    rows = []
    for record in records:
        va = int(record["va"], 16)
        if va not in entries:
            raise SystemExit(f"{record['va']} is not an exported address")
        for name in entries[va].symbols:
            shard, state = states.get(name, ("?", "MISSING"))
            if shard != record["shard"] or state != STATE:
                raise SystemExit(f"{name}: shard {shard} state {state} in the map")
        row = examine(image, entries[va], before)
        if row["status"] != "proven":
            raise SystemExit(f"{record['va']}: {row.get('reason')} {row.get('detail')}")
        rows.append(row)
    for row, record in zip(mark_overlaps(image, rows), records):
        if row["status"] != "proven":
            raise SystemExit(f"{record['va']}: {row['reason']}")
        fresh = ledger_record(row)
        if fresh != record:
            keys = sorted(key for key in fresh if fresh[key] != record.get(key))
            raise SystemExit(f"{record['va']}: ledger differs in {', '.join(keys)}")
    if database is not None:
        function_table = function_rows(database)
        for record in records:
            name, domain = function_table.get(int(record["va"], 16), (None, None))
            if domain != record["shard"] or name != record["entry_witness"]["symbols"][0]:
                raise SystemExit(f"{record['va']}: no matching function row")
    return by_shard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="examine every exported address")
    scan_parser.add_argument("library", choices=sorted(LIBRARIES))
    scan_parser.add_argument("image", type=Path)
    scan_parser.add_argument("--out", type=Path, required=True)
    scan_parser.add_argument("--map", type=Path)
    scan_parser.add_argument("--jobs", type=int, default=4)
    ledger_parser = sub.add_parser("ledger", help="write the ledger from a scan")
    ledger_parser.add_argument("library", choices=sorted(LIBRARIES))
    ledger_parser.add_argument("scan", type=Path)
    ledger_parser.add_argument("--map", type=Path)
    apply_parser = sub.add_parser("apply", help="move the ledger's items in the shards")
    apply_parser.add_argument("library", choices=sorted(LIBRARIES))
    apply_parser.add_argument("--map", type=Path)
    apply_parser.add_argument("--db", type=Path)
    verify_parser = sub.add_parser("verify", help="re-prove every ledger row from the image")
    verify_parser.add_argument("library", choices=sorted(LIBRARIES))
    verify_parser.add_argument("image", type=Path)
    verify_parser.add_argument("--map", type=Path)
    verify_parser.add_argument("--db", type=Path)
    args = parser.parse_args(argv)
    library = LIBRARIES[args.library]
    map_dir = args.map or library.map_dir

    if args.command == "scan":
        payload = scan(library, args.image, args.out, map_dir, args.jobs)
        print(f"examined {payload['examined']} exported addresses -> {payload['path']}")
        for reason, count in payload["summary"].items():
            print(f"  {count:6d}  {reason}")
        return 0
    if args.command == "ledger":
        records = ledger_from_scan(args.scan)
        by_shard = check_ledger(records)
        write_ledger(map_dir / "leaf-functions.jsonl", records)
        print(f"wrote {len(records)} records to {map_dir / 'leaf-functions.jsonl'}: "
              f"{dict(sorted(by_shard.items()))}")
        return 0
    if args.command == "apply":
        records = read_ledger(map_dir / "leaf-functions.jsonl")
        check_ledger(records)
        report = apply(library, records, map_dir, args.db)
        for domain, entry in sorted(report.items()):
            if entry["exports"] or entry["function_rows_left"]:
                print(f"{domain}: {json.dumps(entry, sort_keys=True)}")
        return 0
    by_shard = verify(library, args.image, map_dir, args.db)
    print(f"verified {sum(by_shard.values())} ledger rows: {dict(sorted(by_shard.items()))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
