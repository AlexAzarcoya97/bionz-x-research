"""Read-only header and record parsers for the ILCE-6700 CP loader stage (E9217, F13).

The a6700 CP boot set is a FAT12 volume (`nflasha8.bin`) holding eleven payload
files.  Three of them carry self-describing containers that a simulator must
reproduce byte for byte before the CP application can run:

* `cpImg.dat`   - ``CPIR`` resource database (552 bitmap records + payload stream)
* `MIS.bin`     - ``MIS_HEAD`` multi-image header (3 load addresses in one file)
* `DmmCfg.bin`  - the ``0x50`` block / ``0x14`` record config stream that
  ``FUN_00C00FA8`` consumes (E9217 section 5)

This module only reads bytes: no QEMU, no camera, no disassembly.  Every parser
is fail-closed - a magic, size or terminator mismatch raises :class:`ContainerError`
instead of returning partial data.  All offsets are file offsets; the CP runtime
addresses printed next to them come from the container headers themselves.

  python -m tools.research.cp_loader summary <cp-fw dir>
  python -m tools.research.cp_loader cpir  <cpImg.dat>
  python -m tools.research.cp_loader mis   <MIS.bin>
  python -m tools.research.cp_loader dmm   <DmmCfg.bin>
  python -m tools.research.cp_loader seq   <loader_spi.bin> --base 0xFE049000

Evidence: docs/evidence/9230-a6700-cp-loader-stage.md.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

CPIR_MAGIC = b"CPIR"
CPIR_HEADER_SIZE = 0x1C   # table offset is the header size on cpImg.dat
CPIR_RECORD_SIZE = 0x14

MIS_MAGIC = b"MIS_HEAD"
MIS_HEADER_SIZE = 0x20

DMM_BLOCK_SIZE = 0x50
DMM_RECORD_SIZE = 0x14
DMM_ID_LIMIT = 0x900          # FUN_00C00FA8 rejects a record id above 0x8FF
DMM_INDEX_LIMIT = 0x401       # FUN_00C00FA8 rejects a block index of 0x401+
DMM_RECORDS_PER_BLOCK = 0xC00  # FUN_00C00FA8 bound on records per block
DMM_END = 0xFFFFFFFF

SEQ_ENTRY_SIZE = 0x20
SEQ_NAME_SIZE = 0x10


class ContainerError(ValueError):
    """A container did not match the structure the loader/parser requires."""


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


# --------------------------------------------------------------------------- CPIR


@dataclass(frozen=True)
class CpirRecord:
    """One ``0x14``-byte CPIR record (a bitmap descriptor).

    ``size`` is both the payload length and the advance of the payload cursor in
    ``FUN_00563b9c``; ``width``/``height`` are the two ``u16`` fields that function
    forwards to ``FUN_00562d10``.  The three trailing ``u32`` fields
    (``field8``/``field12``/``field16``) are not read there; their meaning is
    unknown ([U] in docs/evidence/9230-a6700-cp-loader-stage.md).
    """

    index: int
    offset: int
    size: int
    width: int
    height: int
    field8: int
    field12: int
    field16: int


@dataclass(frozen=True)
class Cpir:
    """CPIR header as read by ``FUN_00563b9c``.

    ``count`` is the ``u16`` at +0x14 (the code reads a halfword), ``gap`` is the
    ``u32`` at +0x18 that the code adds after the record table before the payload
    stream starts.
    """

    version: tuple[int, int]
    total_size: int
    table_offset: int
    record_size: int
    count: int
    reserved0: int
    gap: int
    records: tuple[CpirRecord, ...]
    payload_offset: int
    payload_size: int

    def payload_slice(self, index: int) -> tuple[int, int]:
        start = self.payload_offset + sum(r.size for r in self.records[:index])
        return start, start + self.records[index].size


def parse_cpir(data: bytes) -> Cpir:
    """Parse a ``CPIR`` database (``FUN_00563b9c`` / CpIrmInitialize layout)."""
    if len(data) < CPIR_HEADER_SIZE or data[:4] != CPIR_MAGIC:
        raise ContainerError("not a CPIR container (magic mismatch)")
    version = struct.unpack_from("<HH", data, 4)
    total_size, table_offset, record_size = struct.unpack_from("<III", data, 8)
    count, reserved0 = struct.unpack_from("<HH", data, 0x14)
    (gap,) = struct.unpack_from("<I", data, 0x18)
    if record_size != CPIR_RECORD_SIZE:
        raise ContainerError(f"unexpected CPIR record size {record_size:#x}")
    if count == 0:
        raise ContainerError("CPIR declares zero records")
    payload_offset = table_offset + record_size * count + gap
    if payload_offset > len(data):
        raise ContainerError("CPIR record table runs past the file end")
    records = []
    for index in range(count):
        off = table_offset + index * record_size
        size, width, height, field8, field12, field16 = struct.unpack_from("<IHHIII", data, off)
        records.append(CpirRecord(index, off, size, width, height, field8, field12, field16))
    payload_size = sum(r.size for r in records)
    if payload_offset + payload_size != total_size:
        raise ContainerError(
            f"CPIR payload sum {payload_size:#x} does not reach total size {total_size:#x}"
        )
    if total_size > len(data):
        raise ContainerError("CPIR total size exceeds the file")
    return Cpir(version, total_size, table_offset, record_size, count, reserved0, gap,
                tuple(records), payload_offset, payload_size)


# ------------------------------------------------------------------------ MIS_HEAD


@dataclass(frozen=True)
class MisImage:
    index: int
    offset: int      # file offset of the image
    address: int     # runtime address = header base + offset
    end: int         # runtime address one past the image (next offset, or base+total_size)


@dataclass(frozen=True)
class MisHead:
    total_size: int
    base: int
    field10: int      # u16 at +0x10 (observed 0)
    count: int        # u16 at +0x12, read as a signed halfword by the loader
    offsets: tuple[int, ...]
    images: tuple[MisImage, ...]


def parse_mis_head(data: bytes) -> MisHead:
    """Parse ``MIS.bin``: magic, size, runtime base, count, per-image offsets.

    The loader dispatcher (``loader_spi.bin`` file 0x4280) reads the base at +0x0C,
    the signed 16-bit count at +0x12 and the offset array at +0x14; for each entry
    it calls the image's entry with ``base + offset``.
    """
    if len(data) < MIS_HEADER_SIZE or data[:8] != MIS_MAGIC:
        raise ContainerError("not a MIS_HEAD container (magic mismatch)")
    total_size = _u32(data, 0x08)
    base = _u32(data, 0x0C)
    field10, count = struct.unpack_from("<HH", data, 0x10)
    if count == 0 or count > 0x40:
        raise ContainerError(f"implausible MIS_HEAD image count {count}")
    if MIS_HEADER_SIZE + 4 * count > len(data):
        raise ContainerError("MIS_HEAD offset array runs past the file end")
    offsets = tuple(_u32(data, 0x14 + 4 * i) for i in range(count))
    for index, off in enumerate(offsets):
        if off != 0 and (off < MIS_HEADER_SIZE or off >= total_size):
            raise ContainerError(f"MIS_HEAD offset {off:#x} outside the image")
        if index and off <= offsets[index - 1]:
            raise ContainerError("MIS_HEAD offsets are not ascending")
    images = []
    for index, off in enumerate(offsets):
        end = base + (offsets[index + 1] if index + 1 < count else total_size)
        images.append(MisImage(index, off, base + off, end))
    return MisHead(total_size, base, field10, count, offsets, tuple(images))


# -------------------------------------------------------------- DMM config stream


@dataclass(frozen=True)
class DmmRecord:
    offset: int
    field0: int
    field4: int
    id: int
    fieldc: int
    flags: int


@dataclass(frozen=True)
class DmmBlock:
    offset: int
    id: int
    index: int
    field0: int
    field4: int
    field10: int
    records: tuple[DmmRecord, ...]
    terminator_offset: int


@dataclass(frozen=True)
class DmmConfig:
    blocks: tuple[DmmBlock, ...]
    terminator_offsets: tuple[int, ...]
    parsed_end: int
    stop_reason: str
    tail: bytes = field(repr=False, default=b"")


def _dmm_records(data: bytes, start: int) -> tuple[list[DmmRecord], int]:
    """Read ``0x14`` records from `start` until the ``0xFFFFFFFF`` terminator."""
    records: list[DmmRecord] = []
    off = start
    while True:
        if off + DMM_RECORD_SIZE > len(data):
            raise ContainerError("record stream runs past the file end")
        f0, f4, ident, fc, flags = struct.unpack_from("<5I", data, off)
        if ident == DMM_END:
            return records, off
        if ident >= DMM_ID_LIMIT:
            raise ContainerError(f"record id {ident:#x} at {off:#x} exceeds {DMM_ID_LIMIT:#x}")
        if len(records) >= DMM_RECORDS_PER_BLOCK:
            raise ContainerError("record count per block exceeds the parser bound")
        records.append(DmmRecord(off, f0, f4, ident, fc, flags))
        off += DMM_RECORD_SIZE


def parse_dmm_config(data: bytes) -> DmmConfig:
    """Parse the ``0x50`` block / ``0x14`` record stream read by ``FUN_00C00FA8``.

    Grammar (from the decompiled parser): repeated ``0x50``-byte block headers,
    each followed by ``0x14``-byte records terminated by a record whose ``+0x08``
    word is ``0xFFFFFFFF``.  A *block* whose ``+0x08`` word is ``0xFFFFFFFF`` is a
    section terminator.  The parser walks until the next block window no longer
    yields a valid record stream; that position is reported, not guessed at.
    """
    blocks: list[DmmBlock] = []
    terminators: list[int] = []
    off = 0
    stop_reason = "file end"
    while off + DMM_BLOCK_SIZE <= len(data):
        f0, f4, ident, index, f10 = struct.unpack_from("<5I", data, off)
        if ident == DMM_END:
            terminators.append(off)
            off += DMM_BLOCK_SIZE
            continue
        if index >= DMM_INDEX_LIMIT:
            stop_reason = f"block index {index:#x} at {off:#x} exceeds {DMM_INDEX_LIMIT:#x}"
            break
        try:
            records, term = _dmm_records(data, off + DMM_BLOCK_SIZE)
        except ContainerError as exc:
            stop_reason = f"{exc} (block at {off:#x})"
            break
        blocks.append(DmmBlock(off, ident, index, f0, f4, f10, tuple(records), term))
        off = term + DMM_RECORD_SIZE
    else:
        stop_reason = "file end"
    return DmmConfig(tuple(blocks), tuple(terminators), off, stop_reason, data[off:])


def parse_dmm_tail(data: bytes, start: int) -> tuple[tuple[int, int, int], ...]:
    """Carve the ``0x10``-stride table that follows the DmmCfg block stream.

    Only a shape check: every row must end with ``0xFFFFFFFF``.  The field
    meanings are unknown ([U] in the evidence record).
    """
    rows = []
    off = start
    while off + 0x10 <= len(data):
        a, b, c, term = struct.unpack_from("<4I", data, off)
        if term != DMM_END:
            break
        rows.append((a, b, c))
        off += 0x10
    return tuple(rows)


# ---------------------------------------------------------------------- seq table


@dataclass(frozen=True)
class SeqEntry:
    index: int
    offset: int
    func: int
    arg: int
    name: str


def parse_seq_table(data: bytes, offset: int, base: int) -> tuple[SeqEntry, ...]:
    """Parse the ``loader_spi.bin`` boot sequence table (13 entries at file 0x9748).

    Entry shape: ``{u64 func; u64 arg; char name[16]}``; the table ends at the
    entry whose ``func`` is zero (``"end on seq tbl"``).
    """
    entries = []
    off = offset
    while off + SEQ_ENTRY_SIZE <= len(data):
        func, arg = struct.unpack_from("<QQ", data, off)
        raw = data[off + 16: off + 16 + SEQ_NAME_SIZE]
        if not all(0x20 <= byte < 0x7F or byte == 0 for byte in raw):
            raise ContainerError(f"sequence entry name at {off:#x} is not printable ASCII")
        name = raw.split(b"\x00", 1)[0].decode("ascii").rstrip()
        entries.append(SeqEntry(len(entries), off, func, arg, name))
        off += SEQ_ENTRY_SIZE
        if func == 0:
            return tuple(entries)
    raise ContainerError("sequence table has no zero-function terminator")


# ---------------------------------------------------------------------------- CLI


def _cmd_cpir(path: Path) -> int:
    c = parse_cpir(path.read_bytes())
    print(f"{path.name}: CPIR version {c.version[0]}.{c.version[1]} "
          f"size {c.total_size:#x} table {c.table_offset:#x} "
          f"record {c.record_size:#x} count {c.count} gap {c.gap:#x}")
    print(f"payload: {c.payload_offset:#x}..{c.payload_offset + c.payload_size:#x} "
          f"({c.payload_size} bytes) sha256 {sha256_file(path)}")
    for r in c.records[:4]:
        lo, hi = c.payload_slice(r.index)
        print(f"  [{r.index:3d}] rec {r.offset:#08x} size {r.size:#07x} {r.width}x{r.height} "
              f"f8 {r.field8:#x} f12 {r.field12:#x} f16 {r.field16:#x} "
              f"payload {lo:#08x}..{hi:#08x}")
    if c.count > 4:
        r = c.records[-1]
        lo, hi = c.payload_slice(r.index)
        print(f"  [{r.index:3d}] rec {r.offset:#08x} size {r.size:#07x} {r.width}x{r.height} "
              f"f8 {r.field8:#x} f12 {r.field12:#x} f16 {r.field16:#x} "
              f"payload {lo:#08x}..{hi:#08x}")
    return 0


def _cmd_mis(path: Path) -> int:
    m = parse_mis_head(path.read_bytes())
    print(f"{path.name}: MIS_HEAD size {m.total_size:#x} base {m.base:#010x} "
          f"field10 {m.field10:#x} count {m.count} sha256 {sha256_file(path)}")
    for img in m.images:
        print(f"  [{img.index}] file {img.offset:#08x} load {img.address:#010x} "
              f"end {img.end:#010x} span {img.end - img.address:#x}")
    return 0


def _cmd_dmm(path: Path) -> int:
    data = path.read_bytes()
    cfg = parse_dmm_config(data)
    print(f"{path.name}: {len(cfg.blocks)} blocks, {len(cfg.terminator_offsets)} section "
          f"terminators at {[hex(t) for t in cfg.terminator_offsets]}")
    print(f"  parsed 0x0..{cfg.parsed_end:#x} stop: {cfg.stop_reason}")
    print(f"  sha256 {sha256_file(path)}")
    total_records = sum(len(b.records) for b in cfg.blocks)
    print(f"  records {total_records}")
    for b in cfg.blocks[:3]:
        print(f"  block {b.offset:#08x} id {b.id:#06x} index {b.index} "
              f"records {len(b.records)} f10 {b.field10:#x}")
    if len(cfg.blocks) > 3:
        b = cfg.blocks[-1]
        print(f"  block {b.offset:#08x} id {b.id:#06x} index {b.index} "
              f"records {len(b.records)} f10 {b.field10:#x}")
    rows = parse_dmm_tail(data, cfg.parsed_end)
    if rows:
        print(f"  tail table {cfg.parsed_end:#x}: {len(rows)} rows of 0x10 ending 0xFFFFFFFF")
        trailer_at = cfg.parsed_end + len(rows) * 0x10
        print(f"  trailer at {trailer_at:#x}: {data[trailer_at:][:64]!r}")
    return 0


def _cmd_seq(path: Path, offset: int, base: int) -> int:
    entries = parse_seq_table(path.read_bytes(), offset, base)
    print(f"{path.name}: {len(entries)} sequence entries from {offset:#x} (image base {base:#x})")
    for e in entries:
        print(f"  [{e.index:2d}] {e.offset:#06x} func {e.func:#010x} arg {e.arg:#x} {e.name!r}")
    return 0


def _cmd_summary(directory: Path) -> int:
    names = ("loader_spi.bin", "mini_ldr.bin", "DGU.bin_", "MIS.bin", "DmmCfg.bin",
             "cpImg.dat", "OldAmtCL.bin", "SysSound.bin", "pcie_phy_fw.bin",
             "cpapp-b.bin", "tomco.txt")
    for name in names:
        path = directory / name
        if not path.is_file():
            print(f"{name}: missing")
            continue
        data = path.read_bytes()
        print(f"{name:16s} {len(data):9d} {sha256_file(path)} {data[:8]!r}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("cpir"); p.add_argument("path", type=Path)
    p = sub.add_parser("mis"); p.add_argument("path", type=Path)
    p = sub.add_parser("dmm"); p.add_argument("path", type=Path)
    p = sub.add_parser("seq"); p.add_argument("path", type=Path)
    p.add_argument("--offset", type=lambda s: int(s, 0), default=0x9748)
    p.add_argument("--base", type=lambda s: int(s, 0), default=0xFE049000)
    p = sub.add_parser("summary"); p.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "cpir":
            return _cmd_cpir(args.path)
        if args.command == "mis":
            return _cmd_mis(args.path)
        if args.command == "dmm":
            return _cmd_dmm(args.path)
        if args.command == "seq":
            return _cmd_seq(args.path, args.offset, args.base)
        return _cmd_summary(args.directory)
    except ContainerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
