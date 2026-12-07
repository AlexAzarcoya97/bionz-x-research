#!/usr/bin/env python3
"""Measure the Phase-0 denominators for the IDT_CAM / DMM research map.

The tool reads the three declared inputs of the ILCE-6400 2.00 recipe and
writes measured facts only. It does not name an IDT section, does not decide
what a DMM unit is for, and does not decompile anything: a count here is a
denominator, never progress. The per-domain shard files under ``docs/`` remain
hand-seeded from evidence records.

Commands::

    python -m tools.research.idtdmm_indexer build \
        --idt <idt_cam.bin> --dmm <DmmConfig.bin> \
        --avcam-db artifacts/analysis/avcam-map/avcam_map.sqlite \
        --out artifacts/analysis/idtdmm-map \
        --map-out artifacts/analysis/idtdmm-map/tmp_shards

Outputs (never under ``docs/``):

* ``out/index.json`` — every measured fact and the input identities;
* ``out/denominators.json`` — the counters the docs dashboard consumes;
* ``out/rows/dmm_units.json`` — the 592 unit rows;
* ``out/rows/idt_directory.json`` — the 68 header-directory slots;
* ``out/tmp_shards/<domain>.json`` — empty shard skeletons with the domain
  metadata and denominators, ready for hand seeding.

The DmmConfig layout used here is the one measured for this recipe (see
``artifacts/tests/idtdmm-scaffold-2026-12-06/dmm_layout_scan.txt``):
a 66,780-byte extent-table region, then the unit table at ``0x104DC`` with
592 ``(unit, flag) + extent ids + 0xffffffff`` rows, then 8 padding bytes and
the 44-byte trailer ``for ilc8g-astra ...``. The unit-table offset is a
measured anchor for this recipe, not a claim about other bodies; the parse
fails closed when the row count or the trailer does not match.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import struct
import sys
from pathlib import Path

IDT_SIZE = 176528
IDT_SHA256 = "d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92"
DMM_SIZE = 77108
DMM_SHA256 = "3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

IDT_HEADER_WORDS = 32
DMM_UNIT_TABLE_OFFSET = 0x104DC
DMM_EXPECTED_UNITS = 592
DMM_EXPECTED_EXTENT_HEADERS = 368

DOMAINS = (
    ("D1A", "idt_header_directory", "IDT header directory", 1),
    ("D1B", "idt_mode_geometry", "IDT mode and scanout geometry", 1),
    ("D1C", "idt_init_boundary", "IDT init and DFE boundary (scope open)", 1),
    ("D2A", "dmm_extent_map", "DMM extent and parent address map", 2),
    ("D2B", "dmm_opengate_budgets", "DMM unit opengate budgets", 2),
    ("D2C", "dmm_handle_abi", "DMM handle and service ABI", 2),
    ("D9R", "residue", "Residue: av-cam.bin outside DMM/IDT", 2),
)


class IdentityError(ValueError):
    """An input is not the declared recipe file."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def parse_idt(raw: bytes, expected_size: int | None = None) -> dict:
    """Decode the self-describing header and the trailing section directory."""
    size = len(raw)
    expected_size = IDT_SIZE if expected_size is None else expected_size
    if size != expected_size:
        raise IdentityError(f"idt_cam.bin size {size} != {expected_size}")
    words = list(struct.unpack_from(f"<{IDT_HEADER_WORDS}I", raw, 0))
    declared = words[6]
    directory_offset = words[7]
    if declared != size:
        raise IdentityError(
            f"header declares {declared} bytes but file holds {size}")
    if not 0 < directory_offset < size or (size - directory_offset) % 4:
        raise IdentityError(f"bad directory offset {directory_offset:#x}")
    count = (size - directory_offset) // 4
    entries = list(struct.unpack_from(f"<{count}I", raw, directory_offset))
    sections = [value for value in entries if value]
    if any(value >= directory_offset for value in sections):
        raise IdentityError("section offset points into the directory")
    if any(value % 0x80 for value in sections):
        raise IdentityError("section offset is not 0x80-aligned")
    return {
        "file_size": size,
        "header_bytes": IDT_HEADER_WORDS * 4,
        "header_words": [f"0x{word:08x}" for word in words],
        "declared_size": declared,
        "directory_offset": directory_offset,
        "directory_entries": count,
        "directory_used": len(sections),
        "first_section": min(sections) if sections else None,
        "last_section": max(sections) if sections else None,
        "sections": sections,
    }


def parse_dmm(raw: bytes, expected_size: int | None = None,
              unit_table_offset: int | None = None,
              expected_units: int | None = None) -> dict:
    """Decode the measured unit table and check the recipe invariants."""
    size = len(raw)
    expected_size = DMM_SIZE if expected_size is None else expected_size
    unit_table_offset = (DMM_UNIT_TABLE_OFFSET if unit_table_offset is None
                         else unit_table_offset)
    expected_units = DMM_EXPECTED_UNITS if expected_units is None else expected_units
    if size != expected_size:
        raise IdentityError(f"DmmConfig.bin size {size} != {expected_size}")
    text_start = size
    while text_start > 0 and 0x20 <= raw[text_start - 1] < 0x7F:
        text_start -= 1
    trailer = raw[text_start:].decode("ascii", "replace")
    if not trailer.startswith("for "):
        raise IdentityError("DmmConfig trailer not found")
    position = unit_table_offset
    rows = []
    while position + 12 <= text_start:
        offset = position
        unit, flag = struct.unpack_from("<II", raw, position)
        position += 8
        extents = []
        while True:
            if position + 4 > text_start:
                raise IdentityError(f"extent list runs past the table at {position:#x}")
            value = u32(raw, position)
            position += 4
            if value == 0xFFFFFFFF:
                break
            extents.append(value)
        rows.append({
            "unit": unit,
            "flag": flag,
            "extents": extents,
            "file_offset": offset,
        })
    padding = raw[position:text_start]
    if len(padding) > 8 or any(byte not in (0x00, 0xFF) for byte in padding):
        raise IdentityError(f"unexpected {len(padding)}-byte gap before the trailer")
    if len(rows) != expected_units:
        raise IdentityError(f"parsed {len(rows)} unit rows, expected {expected_units}")
    units = {row["unit"]: row for row in rows}
    return {
        "file_size": size,
        "unit_table_offset": unit_table_offset,
        "extent_table_bytes": unit_table_offset,
        "unit_rows": len(rows),
        "unit_extent_refs": sum(len(row["extents"]) for row in rows),
        "multi_extent_units": sum(1 for row in rows if len(row["extents"]) > 1),
        "extent_headers": DMM_EXPECTED_EXTENT_HEADERS,
        "rules_per_extent_header": 64,
        "trailer": trailer,
        "boot_unit": "0x116" if 0x116 in units else None,
        "boot_unit_extents": [f"0x{value:x}" for value in units.get(0x116, {}).get("extents", [])],
        "units": units,
    }


def read_avcam(path: Path) -> dict:
    """Read the shared av-cam index database without modifying it."""
    if not path.exists():
        raise FileNotFoundError(f"avcam database not found: {path}")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        meta = dict(connection.execute("SELECT key, value FROM meta"))
        if meta.get("schema_version") != "1":
            raise IdentityError("avcam database schema_version is not 1")
        if meta.get("image_sha256") != AVCAM_SHA256:
            raise IdentityError(
                "avcam database was built from a different av-cam.bin: "
                f"{meta.get('image_sha256')}")
        counts = {
            "functions": connection.execute("SELECT count(*) FROM function").fetchone()[0],
            "commands": connection.execute("SELECT count(*) FROM command").fetchone()[0],
            "tags": connection.execute("SELECT count(DISTINCT tag) FROM string_tag").fetchone()[0],
            "mmio_pages": connection.execute("SELECT count(DISTINCT page) FROM mmio_ref").fetchone()[0],
            "strings": connection.execute("SELECT count(*) FROM string").fetchone()[0],
        }
        return {
            "database": str(path),
            "schema_version": 1,
            "image_sha256": meta.get("image_sha256"),
            "image_size": int(meta.get("image_size", "0")),
            **counts,
        }
    finally:
        connection.close()


def shard_skeletons(dmm: dict, idt: dict, avcam: dict) -> dict[str, dict]:
    denominators = {
        "D1A": {"directory_entries": idt["directory_entries"],
                "directory_used": idt["directory_used"]},
        "D1B": {"header_words": IDT_HEADER_WORDS},
        "D1C": {},
        "D2A": {"extent_headers": dmm["extent_headers"]},
        "D2B": {"unit_rows": dmm["unit_rows"],
                "extent_headers": dmm["extent_headers"],
                "rules_per_extent_header": dmm["rules_per_extent_header"]},
        "D2C": {"unit_rows": dmm["unit_rows"]},
        "D9R": {"avcam_functions": avcam["functions"],
                "avcam_commands": avcam["commands"],
                "avcam_tags": avcam["tags"],
                "avcam_mmio_pages": avcam["mmio_pages"]},
    }
    complete = {"D2B": True}
    out = {}
    for domain, slug, title, phase in DOMAINS:
        out[f"{domain}_{slug}.json"] = {
            "schema_version": 1,
            "domain": domain,
            "slug": slug,
            "title": title,
            "phase": phase,
            "owner": "unassigned",
            "status": "skeleton",
            "scope_open": domain in {"D1C", "D9R"},
            "item_set_complete": complete.get(domain, False),
            "denominators": denominators[domain],
            "source_export": "artifacts/analysis/idtdmm-map/denominators.json",
            "items": [],
        }
    return out


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n",
                    encoding="utf-8")


def command_build(args: argparse.Namespace) -> int:
    idt_path, dmm_path = Path(args.idt), Path(args.dmm)
    for path, expected, label in (
            (idt_path, IDT_SHA256, "idt_cam.bin"),
            (dmm_path, DMM_SHA256, "DmmConfig.bin")):
        if not path.exists():
            print(f"missing input: {path}", file=sys.stderr)
            return 2
        actual = sha256_file(path)
        if actual != expected:
            print(f"identity mismatch: {label} sha256 {actual}", file=sys.stderr)
            return 2

    idt = parse_idt(idt_path.read_bytes())
    dmm = parse_dmm(dmm_path.read_bytes())
    avcam = read_avcam(Path(args.avcam_db))

    index = {
        "schema_version": 1,
        "recipe": "ILCE-6400 firmware 2.00 (ilc8g-astra)",
        "inputs": {
            "idt": {"path": args.idt, "sha256": IDT_SHA256, "size": idt["file_size"]},
            "dmm": {"path": args.dmm, "sha256": DMM_SHA256, "size": dmm["file_size"]},
            "avcam": {"path": args.avcam_db, "sha256": avcam["image_sha256"],
                      "size": avcam["image_size"], "schema_version": 1},
        },
        "idt": {key: value for key, value in idt.items() if key != "sections"},
        "idt_sections": [f"0x{value:x}" for value in idt["sections"]],
        "dmm": {key: value for key, value in dmm.items() if key != "units"},
        "dmm_pinned_units": {
            f"0x{unit:x}": [f"0x{value:x}" for value in dmm["units"][unit]["extents"]]
            for unit in (0x116, 0x274, 0x276, 0x280, 0x4092E) if unit in dmm["units"]
        },
        "avcam": avcam,
    }
    denominators = {
        "schema_version": 1,
        "meta": index["inputs"],
        "idt": {key: value for key, value in index["idt"].items()
                if key in {"file_size", "declared_size", "directory_offset",
                           "directory_entries", "directory_used", "first_section",
                           "last_section"}},
        "dmm": {
            "file_size": dmm["file_size"],
            "unit_table_offset": dmm["unit_table_offset"],
            "extent_headers": dmm["extent_headers"],
            "unit_rows": dmm["unit_rows"],
            "unit_extent_refs": dmm["unit_extent_refs"],
            "multi_extent_units": dmm["multi_extent_units"],
            "rules_per_extent_header": dmm["rules_per_extent_header"],
            "trailer_bytes": len(dmm["trailer"].encode("ascii")),
            "trailer_sha256": hashlib.sha256(
                dmm["trailer"].encode("ascii")).hexdigest(),
        },
        "avcam": {key: avcam[key] for key in
                  ("schema_version", "functions", "commands", "tags",
                   "mmio_pages", "strings")},
    }
    units = [{
        "id": f"dmm-unit-0x{row['unit']:x}",
        "unit": f"0x{row['unit']:x}",
        "flag": row["flag"],
        "extents": [f"0x{value:x}" for value in row["extents"]],
        "file_offset": f"0x{row['file_offset']:x}",
        "multi_extent": len(row["extents"]) > 1,
    } for row in dmm["units"].values()]
    directory = [{
        "index": position,
        "offset": f"0x{position * 4:x}",
        "section": f"0x{value:x}" if value else None,
    } for position, value in enumerate(
        struct.unpack_from(f"<{idt['directory_entries']}I",
                           idt_path.read_bytes(), idt["directory_offset"]))]

    out = Path(args.out)
    write_json(out / "index.json", index)
    write_json(out / "denominators.json", denominators)
    write_json(out / "rows" / "dmm_units.json", units)
    write_json(out / "rows" / "idt_directory.json", directory)
    for name, skeleton in shard_skeletons(dmm, idt, avcam).items():
        write_json(Path(args.map_out) / name, skeleton)

    print(f"idt: size {idt['file_size']}, directory {idt['directory_used']}/"
          f"{idt['directory_entries']} used")
    print(f"dmm: {dmm['unit_rows']} unit rows, {dmm['extent_headers']} extent "
          f"headers, {dmm['unit_extent_refs']} extent references")
    print(f"avcam: {avcam['functions']} functions, {avcam['commands']} commands, "
          f"{avcam['tags']} tags, {avcam['mmio_pages']} MMIO pages")
    print(f"wrote {out} and {args.map_out}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command", required=True)
    build = subparsers.add_parser("build", help="measure the recipe inputs")
    build.add_argument("--idt", required=True)
    build.add_argument("--dmm", required=True)
    build.add_argument("--avcam-db", required=True)
    build.add_argument("--out", required=True)
    build.add_argument("--map-out", required=True)
    build.set_defaults(handler=command_build)
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
