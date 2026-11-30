"""CP unit-config record contract: builder, parser model and validator.

The Sony A6700 CP firmware (`cpapp-b.bin`) reads its unit/group configuration from one flat
byte stream resolved by `dmm_module_GetConfigData` (`FUN_00591F04` at VA `0x00591F04`,
called through the veneer at `0x00BFE4E6`).  The reader keeps a single cursor over that
stream (`_DAT_019D8078`, bss `0x019D8078`) and each call copies the *next* `len` bytes, so
the whole record set is a sequential stream.  Three consumers walk it in order:

1. `FUN_00C00FA8` (VA `0x00C00FA8`, 810 B) - the table parser modelled here: `0x50`-byte
   block records and `0x14`-byte entry records.
2. `FUN_00C02BEE` (VA `0x00C02BEE`) - `8`-byte group records, each followed by `4`-byte
   member ids, until a group id of `0xFFFFFFFF`.
3. A `0x2C`-byte trailer read by the *terminating* group (`0x00C02C58` ->
   `GetConfigData(0x01A69824, 0x2C)`); in `DmmCfg.bin` it holds the build string
   ``for ilc8g8g26m-ipsxcp    2025/01/16 15:20:57``.

The offsets below are read straight out of the parser's disassembly (Ghidra listing and an
independent capstone decode of the same bytes); see `docs/evidence/9232-a6700-cp-unit-config.md` for the
instruction-level receipts and the `[O]/[I]/[A]/[U]` grading of every field.

Layout summary (all little-endian, parser stream):

    0x50 block record                        0x14 entry record
    +0x00 u32  record-array pointer*         +0x00 u32 key / base
    +0x04 u16  passed through                +0x04 u16 attr low
    +0x06 u16  passed through                +0x06 u16 attr high (== 5 is special)
    +0x08 u32  0xFFFFFFFF = terminator       +0x08 u32 unit id (<= 0x8FF, -1 = terminator)
    +0x0C u32  block ordinal (stage B)       +0x0C u32 size / extent
    +0x10 0x40 payload bytes                 +0x10 u32 flags (bit 30, bit 27)

`*` the parser itself writes the pointer, so an on-disk block always carries `0` there.

Boundary assertions in the parser call `FUN_00C00E4C`, which posts an OSAL log record of
type `0x0E` to queue `0x008F0139` and then executes `UDF #0xFE`; every limit below is
therefore fatal, not a silent truncation.

  python -m tools.research.cp_unit_config build artifacts/tests/cp_unit_config.bin
  python -m tools.research.cp_unit_config dump  artifacts/a6700-boot/cp-fw/DmmCfg.bin
  python -m tools.research.cp_unit_config check artifacts/a6700-boot/cp-fw/DmmCfg.bin

Fixtures: `build_minimal()` is the smallest accepted stream, `build_stage_a()` reproduces
the captured stage-A part byte for byte (`DmmCfg.bin[0x0000:0x0190]`) and `build_default()`
is a full-shape stream (captured stage A + one modelled stage-B block + group section +
trailer).  `parse()` is a faithful replay of the parser; `rebuild()` proves the offsets by
re-emitting a captured stream byte for byte.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

# --- record geometry (FUN_00C00FA8) ----------------------------------------

BLOCK_SIZE = 0x50
ENTRY_SIZE = 0x14
PAYLOAD_OFF = 0x10
PAYLOAD_SIZE = 0x40

BLOCK_F0 = 0x00  # u32, parser writes the entry-array pointer here
BLOCK_F4 = 0x04  # u16, copied verbatim
BLOCK_F6 = 0x06  # u16, copied verbatim
BLOCK_F8 = 0x08  # u32, 0xFFFFFFFF ends the current stage
BLOCK_FC = 0x0C  # u32, stage-B block ordinal (<= 0x400)

ENTRY_KEY = 0x00  # u32 key / base address
ENTRY_ATTR = 0x04  # u32, split into two u16 halves at +0x04 and +0x06
ENTRY_UNIT = 0x08  # u32 unit id, <= 0x8FF, 0xFFFFFFFF terminates the block
ENTRY_EXTENT = 0x0C  # u32 size / extent
ENTRY_FLAGS = 0x10  # u32 flags: bit 30 (0x40000000) and bit 27 (0x08000000) are read

SENTINEL = 0xFFFFFFFF

# --- parser limits (each one is a fatal assert, see module docstring) ------

STAGE_A_BLOCK_READS = 2  # 0x00C0107C: fault when block index + 2 >= 3
STAGE_A_SLOTS = 0x40  # 0x00C01054: fault when running slot counter > 0x40
STAGE_B_BLOCK_READS = 0x400  # 0x00C0128C: fault when block index + 1 > 0x400
STAGE_B_SLOTS = 0xC00  # 0x00C01252: fault when accumulated slots > 0xC00
STAGE_B_BLOCK_SLOTS = 0x260  # 0x00C0125C: fault when per-block slots > 0x260
STAGE_B_INDEX_MAX = 0x400  # 0x00C0112C: fault when block +0x0C > 0x400
UNIT_KEY_MAX = 0x8FF  # 0x00C01042 / 0x00C0118C: fault when unit id >= 0x900
UNIT_LIST_MAX = 0xC7  # 0x00C0119E: fault when a unit already has > 0xC7 blocks
FLAG_LIST_MAX = 0x20  # 0x00C011DC: fault at 32 flagged entries
FLAG27_MAX = 7  # 0x00C01208: fault above 7 bit-27 entries

# --- runtime destination tables (parser side) ------------------------------

TABLE_A_BASE = 0x023A3C60  # stage-A blocks, 2 x 0x50 (ends at TABLE_B_BASE)
TABLE_B_BASE = 0x023A3D00  # stage-B blocks, 0x400 x 0x50
TABLE_A_ENTRIES = 0x0257B7A4  # stage-A entry area, 0x40 x 0x14
TABLE_B_ENTRIES = 0x0257BCA4  # stage-B entry area, 0xC00 x 0x14
TABLE_UNIT_LIST = 0x023B7D00  # unit id -> 200 block ordinals, stride 0x320
TABLE_UNIT_COUNT = 0x0257A502  # u16 per unit id 0..0x8FF, 0x900 x 2 bytes
TABLE_BLOCK_ORDINAL = 0x02579D00  # u16 per block +0x0C index, 0x401 entries
TABLE_FLAGGED = 0x0257B704  # 32 u32 unit ids with entry flags bit 30
GLOBAL_TABLE_A = 0x019D7E04  # parser stores TABLE_A_BASE here on success
GLOBAL_TABLE_B = 0x019D7E08  # parser stores TABLE_B_BASE here
GLOBAL_GROUP_TABLE = 0x019D8070  # written by FUN_00C02BEE, read by FUN_00C02C6E
GROUP_TABLE_BASE = 0x025B6A68  # 8-byte group records
GROUP_MEMBERS_BASE = 0x025B8A68  # 4-byte member ids
GROUP_MAX = 0x400
GROUP_MEMBER_MAX = 0xC00
TRAILER_SIZE = 0x2C

# Terminator records as they appear in DmmCfg.bin (observed bytes, not required by the
# parser: only the +0x08 word is tested).  The captured file actually uses two stage-B
# flag words (0x10F x155 and 0x10000 x21); build_stream emits TERM_ENTRY_B and rebuild()
# keeps whatever each block carried, so both reproduce the file.
TERM_ENTRY_A = (0x00000000, 0x00000000, SENTINEL, SENTINEL, 0x00000001)
TERM_ENTRY_B = (0x00000000, 0x00000004, SENTINEL, SENTINEL, 0x0000010F)


class ContractError(ValueError):
    """A value cannot be represented by the on-disk contract."""


class ParseError(Exception):
    """The parser model rejected the stream.

    ``fatal`` is True when the firmware would reach FUN_00C00E4C (UDF, non-returning);
    False means GetConfigData failed or the supplied blob ended, i.e. the parser returns
    non-zero and the caller (`FUN_00BFFA2E`) bails out without installing the registry.
    """

    def __init__(self, reason: str, offset: int, fatal: bool) -> None:
        super().__init__(f"{reason} (offset {offset:#x}, fatal={fatal})")
        self.reason = reason
        self.offset = offset
        self.fatal = fatal


# --- record model ----------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    """One 0x14 entry record."""

    key: int = 0
    attr: int = 0
    unit: int = SENTINEL
    size: int = 0
    flags: int = 0

    @property
    def attr_lo(self) -> int:
        return self.attr & 0xFFFF

    @property
    def attr_hi(self) -> int:
        return (self.attr >> 16) & 0xFFFF

    def pack(self) -> bytes:
        for name, value, bits in (
            ("key", self.key, 32),
            ("attr", self.attr, 32),
            ("unit", self.unit, 32),
            ("size", self.size, 32),
            ("flags", self.flags, 32),
        ):
            if not 0 <= value < (1 << bits):
                raise ContractError(f"entry {name} out of range: {value:#x}")
        return struct.pack("<5I", self.key, self.attr, self.unit, self.size, self.flags)

    @property
    def is_terminator(self) -> bool:
        return self.unit == SENTINEL


@dataclass(frozen=True)
class Block:
    """One 0x50 block record plus the entries that follow it in the stream."""

    f0: int = 0
    f4: int = 0
    f6: int = 0
    f8: int = 0
    fc: int = 0
    payload: bytes = bytes(PAYLOAD_SIZE)
    entries: tuple[Entry, ...] = ()

    def pack(self) -> bytes:
        if self.f4 > 0xFFFF or self.f6 > 0xFFFF:
            raise ContractError("block +0x04/+0x06 are u16")
        if len(self.payload) != PAYLOAD_SIZE:
            raise ContractError(f"block payload must be {PAYLOAD_SIZE} bytes")
        head = struct.pack("<IHHII", self.f0, self.f4, self.f6, self.f8, self.fc)
        assert len(head) == PAYLOAD_OFF
        return head + bytes(self.payload)

    @property
    def is_terminator(self) -> bool:
        return self.f8 == SENTINEL

    @classmethod
    def from_bytes(cls, data: bytes, offset: int = 0) -> "Block":
        head = data[offset:offset + PAYLOAD_OFF]
        f0, f4, f6, f8, fc = struct.unpack("<IHHII", head)
        payload = data[offset + PAYLOAD_OFF:offset + BLOCK_SIZE]
        return cls(f0, f4, f6, f8, fc, payload)


def unpack_entry(data: bytes, offset: int = 0) -> Entry:
    return Entry(*struct.unpack_from("<5I", data, offset))


def terminator_block(*, f4: int = 0, f6: int = 0) -> Block:
    return Block(f0=0, f4=f4, f6=f6, f8=SENTINEL, fc=0)


def terminator_entry(stage: str) -> Entry:
    key, attr, unit, size, flags = TERM_ENTRY_A if stage == "A" else TERM_ENTRY_B
    assert unit == SENTINEL
    return Entry(key, attr, unit, size, flags)


# --- observed content of the captured stream (DmmCfg.bin, [O]) -------------
# Every record below was read out of the file and cross-checked twice: once against this
# module's decode and once against the independent decode in
# artifacts/a6700-boot/analysis/cp-dmm-9061003c-contract.md.  A run-time receipt
# (cp-run-042/043) reports the same eleven +0x08 values 0x1F, 0x0F, 0x20, 0x21, 0x2CE,
# 0x31, 0x22, 0x2CF, 0x0E, 0x0C, 0x392 in that order.
EXTENTS: tuple[Entry, ...] = (
    Entry(key=0x10000000, attr=0x00080014, unit=0x01F, size=0x04200000, flags=0x1),
    Entry(key=0x14200000, attr=0x00080014, unit=0x00F, size=0x04B00000, flags=0x1),
    Entry(key=0x18D00000, attr=0x00080014, unit=0x020, size=0x02B00000, flags=0x1),
    Entry(key=0x1B800000, attr=0x00080014, unit=0x021, size=0x06300000, flags=0x1),
    Entry(key=0x21B00000, attr=0x00080014, unit=0x2CE, size=0x00100000, flags=0x1),
    Entry(key=0x21C00000, attr=0x00080014, unit=0x031, size=0x18300000, flags=0x1),
    Entry(key=0x39F00000, attr=0x00080014, unit=0x022, size=0x06000000, flags=0x1),
    Entry(key=0x3FF00000, attr=0x00080014, unit=0x2CF, size=0x00100000, flags=0x1),
    Entry(key=0x00000000, attr=0x00050014, unit=0x00E, size=0x40000000, flags=0x2),
    Entry(key=0xFE000000, attr=0x00000011, unit=0x00C, size=0x00500000, flags=0x10000),
    Entry(key=0xFE800000, attr=0x00000011, unit=0x392, size=0x00500000, flags=0x10000),
)
STAGE_A_PAYLOAD = bytes([0x00, 0x01] + [0] * (PAYLOAD_SIZE - 2))  # 0x00000100 then zeros
STAGE_B_BLOCK0 = (0x1F, 1, bytes([0x01] * PAYLOAD_SIZE))  # +0x08, +0x0C, payload
STAGE_B_ENTRIES0: tuple[Entry, ...] = (
    Entry(key=0x00000000, attr=0x00000008, unit=0x223, size=0x00064000, flags=0x0000010F),
    Entry(key=0x00000000, attr=0x00000008, unit=0x224, size=0x0000C800, flags=0x0000010F),
)
GROUPS: tuple[tuple[int, tuple[int, ...]], ...] = ((0x173762, (0x4E,)), (0x170D0B, (0x52,)))
TRAILER = b"for ilc8g8g26m-ipsxcp    2025/01/16 15:20:57"


# --- structural validation -------------------------------------------------


@dataclass
class Finding:
    level: str  # "error" (contract violation) or "note" (observed, not required)
    where: str
    message: str


def _check_entry(entry: Entry, where: str, *, allow_terminator: bool, findings: list[Finding]) -> None:
    if entry.is_terminator:
        if not allow_terminator:
            findings.append(Finding("error", where, "terminator entry in a position that needs a value"))
        return
    if entry.unit > UNIT_KEY_MAX:
        findings.append(
            Finding("error", where, f"unit id {entry.unit:#x} exceeds {UNIT_KEY_MAX:#x} (parser faults)")
        )


def validate(stage_a: Sequence[Block], stage_b: Sequence[Block]) -> list[Finding]:
    """Check a config against every limit the parser enforces (and a few it does not).

    Stage A uses one counter for both blocks and entries (``r8`` = non-terminator blocks +
    non-terminator entries, compared against ``0x40`` before every entry read), stage B
    keeps ``r9`` = per-block ``(1 + entries)`` sums against ``0xC00`` and ``r8`` per block
    against ``0x260``.
    """
    findings: list[Finding] = []
    if len(stage_a) > STAGE_A_BLOCK_READS - 1:
        findings.append(
            Finding("error", "stage A", f"{len(stage_a)} blocks; at most {STAGE_A_BLOCK_READS - 1} "
                    "are readable before the terminator block")
        )
    r8 = 0
    for i, block in enumerate(stage_a):
        where = f"stage A block {i}"
        if block.is_terminator:
            findings.append(Finding("error", where, "only the terminator block may set +0x08 = -1"))
            continue
        r8 += 1  # 0x00C0103A: the block itself bumps the shared counter
        for j, entry in enumerate(list(block.entries) + [None]):
            # every 0x14 read is preceded by the 0x40 check, the implicit terminator included
            if r8 > STAGE_A_SLOTS:
                findings.append(Finding("error", f"{where} entry {j}",
                                        f"slot counter reached {r8}; limit {STAGE_A_SLOTS}"))
                break
            if entry is None:
                break
            _check_entry(entry, f"{where} entry {j}", allow_terminator=False, findings=findings)
            if not entry.is_terminator:
                r8 += 1
    if len(stage_b) > STAGE_B_BLOCK_READS - 1:
        findings.append(
            Finding("error", "stage B", f"{len(stage_b)} blocks; the parser allows {STAGE_B_BLOCK_READS - 1} "
                    "before the terminator block")
        )
    total = 0
    ordinals: list[int] = []
    for i, block in enumerate(stage_b):
        where = f"stage B block {i}"
        if block.is_terminator:
            findings.append(Finding("error", where, "only the terminator block may set +0x08 = -1"))
            continue
        if block.fc > STAGE_B_INDEX_MAX:
            findings.append(Finding("error", where, f"block ordinal {block.fc:#x} > {STAGE_B_INDEX_MAX:#x}"))
        ordinals.append(block.fc)
        per_block = 1  # 0x00C01182
        for j, entry in enumerate(list(block.entries) + [None]):
            if total + per_block > STAGE_B_SLOTS:
                findings.append(Finding("error", f"{where} entry {j}",
                                        f"slot counter reached {total + per_block}; limit {STAGE_B_SLOTS}"))
                break
            if per_block > STAGE_B_BLOCK_SLOTS:
                findings.append(Finding("error", f"{where} entry {j}",
                                        f"block slot counter reached {per_block}; limit {STAGE_B_BLOCK_SLOTS}"))
                break
            if entry is None:
                break
            _check_entry(entry, f"{where} entry {j}", allow_terminator=False, findings=findings)
            if not entry.is_terminator:
                per_block += 1
        total += per_block
    if len(set(ordinals)) != len(ordinals):
        findings.append(
            Finding("note", "stage B", "block +0x0C ordinals are not unique; the reverse map at "
                    f"{TABLE_BLOCK_ORDINAL:#x} keeps the last writer")
        )
    return findings


# --- builder ---------------------------------------------------------------


def build_stream(
    stage_a: Sequence[Block] = (),
    stage_b: Sequence[Block] = (),
    *,
    a_terminator: Block | None = None,
    b_terminator: Block | None = None,
    strict: bool = True,
) -> bytes:
    """Serialise the parser stream: [A block + entries + term][A term][B ...][B term]."""
    if strict:
        findings = [f for f in validate(stage_a, stage_b) if f.level == "error"]
        if findings:
            raise ContractError("; ".join(f"{f.where}: {f.message}" for f in findings))
    out = bytearray()
    for block in stage_a:
        out += block.pack()
        for entry in block.entries:
            out += entry.pack()
        out += terminator_entry("A").pack()
    out += (a_terminator or terminator_block()).pack()
    for block in stage_b:
        out += block.pack()
        for entry in block.entries:
            out += entry.pack()
        out += terminator_entry("B").pack()
    out += (b_terminator or terminator_block()).pack()
    return bytes(out)


def build_minimal() -> bytes:
    """Smallest stream the parser accepts: two terminator blocks, 0xA0 bytes."""
    return build_stream()


def build_stage_a() -> bytes:
    """The captured stage-A part plus a stage-B sentinel block: a complete stream.

    `build_stage_a()[:0x190]` is byte-identical to `DmmCfg.bin[0x0000:0x0190]`: one block
    record, the eleven observed extent entries, the `-1` entry terminator and the stage-A
    sentinel block.  This is the shape the runtime receipt measured at
    `[0x023A3C60]`/`[0x023A3D00]`.
    """
    out = bytearray(Block(payload=STAGE_A_PAYLOAD, entries=EXTENTS).pack())
    for entry in EXTENTS:
        out += entry.pack()
    out += terminator_entry("A").pack()
    out += terminator_block().pack()
    out += terminator_block().pack()  # stage B: no blocks, ends immediately
    return bytes(out)


def build_default() -> bytes:
    """Full-shape fixture: captured stage A, one modelled stage-B block, groups, trailer.

    Everything through the stage-A sentinel block is byte-identical to the capture; the
    stage-B tail (one block carrying the observed block-0 header and two observed entries),
    the two observed group records and the observed `0x2C` trailer complete the stream so
    the group reader runs too.  That tail is *constructed*: the real file has 176 blocks.
    """
    f8, fc, payload = STAGE_B_BLOCK0
    stage_b = Block(f8=f8, fc=fc, payload=payload, entries=STAGE_B_ENTRIES0)
    stream = build_stream((Block(payload=STAGE_A_PAYLOAD, entries=EXTENTS),), (stage_b,))
    return stream + build_groups(GROUPS) + TRAILER


def rebuild(result: ParseResult) -> bytes:
    """Re-emit the parser part of a stream from a parse result.

    Byte-exact for any blob that followed the contract, which is what makes the offsets in
    this module checkable against a real file instead of assumed.  Each block keeps the
    terminator record it actually carried: `DmmCfg.bin` uses two different terminator
    flag words (`0x10F` and `0x10000`), and the parser only tests `+0x08`.
    """
    out = bytearray()
    for block in list(result.stage_a) + list(result.stage_b):
        out += block.block.pack()
        for item in block.entries:
            out += item.entry.pack()
    return bytes(out)


def build_groups(groups: Iterable[tuple[int, Sequence[int]]]) -> bytes:
    """Serialise the 8-byte group / 4-byte member list read by FUN_00C02BEE."""
    out = bytearray()
    count = 0
    members = 0
    for group_id, ids in groups:
        if group_id == SENTINEL:
            raise ContractError(f"group id {group_id:#x} is the terminator")
        out += struct.pack("<II", group_id, 0)
        count += 1
        for member in ids:
            if member == SENTINEL:
                raise ContractError(f"member id {member:#x} is the terminator")
            out += struct.pack("<I", member)
            members += 1
        out += struct.pack("<I", SENTINEL)
    if count > GROUP_MAX:
        raise ContractError(f"{count} groups; limit {GROUP_MAX}")
    if members > GROUP_MEMBER_MAX:
        raise ContractError(f"{members} members; limit {GROUP_MEMBER_MAX}")
    out += struct.pack("<II", SENTINEL, 0)  # the terminator is still an 8-byte group record
    return bytes(out)


# --- parser model (FUN_00C00FA8) -------------------------------------------

@dataclass
class ParsedEntry:
    offset: int
    entry: Entry


@dataclass
class ParsedBlock:
    stage: str
    index: int
    offset: int
    block: Block
    entries: list[ParsedEntry] = field(default_factory=list)
    entry_pointer: int = 0  # value the parser stores at block +0x00
    ordinal: int = 0  # the parser's own block index (stage B unit lists)

    @property
    def read_slots(self) -> int:
        """0x14 records this block consumed from the stream (entries plus terminator)."""
        return len(self.entries)

    @property
    def slot_count(self) -> int:
        """Contribution to the stage-B counter: 1 + non-terminator entries."""
        return 1 + len([e for e in self.entries if not e.entry.is_terminator])


@dataclass
class ParseResult:
    stage_a: list[ParsedBlock]
    stage_b: list[ParsedBlock]
    cursor: int
    units: dict[int, list[int]]  # unit id -> 0-based stage-B block ordinals, in list order
    flagged: list[int]  # unit ids whose entry flags carry bit 30 (table 0x0257B704)
    flag_count: int  # counter 0x019D7E0C, bounded by 32
    flag27_count: int  # counter 0x019D7E10, bounded by 8
    flag27_word: int | None  # last value written to 0x0257B784
    block_ordinals: dict[int, int]  # block +0x0C -> 0-based block index

    @property
    def entries(self) -> list[ParsedEntry]:
        return [e for block in self.stage_a + self.stage_b for e in block.entries]

    @property
    def stage_a_entries(self) -> int:
        return sum(1 for b in self.stage_a for e in b.entries if not e.entry.is_terminator)

    @property
    def stage_b_entries(self) -> int:
        return sum(1 for b in self.stage_b for e in b.entries if not e.entry.is_terminator)

    @property
    def stage_a_blocks(self) -> int:
        return sum(1 for b in self.stage_a if not b.block.is_terminator)

    @property
    def stage_b_blocks(self) -> int:
        return sum(1 for b in self.stage_b if not b.block.is_terminator)

    @property
    def stage_a_slots(self) -> int:
        """The stage-A counter: non-terminator blocks plus non-terminator entries."""
        return sum(1 + len([e for e in b.entries if not e.entry.is_terminator])
                   for b in self.stage_a if not b.block.is_terminator)

    @property
    def stage_b_slots(self) -> int:
        """The stage-B counter: sum of (1 + entries) over non-terminator blocks."""
        return sum(b.slot_count for b in self.stage_b if not b.block.is_terminator)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, size: int) -> tuple[int, bytes]:
        if self.pos + size > len(self.data):
            raise ParseError(
                f"blob ends after {len(self.data):#x} bytes, needed {size:#x} more", self.pos, False
            )
        start = self.pos
        self.pos += size
        return start, self.data[start:start + size]


def parse(data: bytes, *, start: int = 0) -> ParseResult:
    """Replay FUN_00C00FA8 over ``data`` (the whole resolved config stream)."""
    reader = _Reader(data)
    reader.pos = start
    stage_a: list[ParsedBlock] = []
    stage_b: list[ParsedBlock] = []
    units: dict[int, list[int]] = {}
    flagged: list[int] = []
    flag_count = 0  # 0x019D7E0C, cleared at 0x00C010C4
    flag27_count = 0  # 0x019D7E10, cleared at 0x00C010B0
    flag27_word: int | None = None
    block_ordinals: dict[int, int] = {}

    # --- stage A: up to two block reads, the last one carries the sentinel ---
    r8 = 0  # shared block/entry counter, 0x00C00FDC
    index = 0
    while True:
        if index + 1 > STAGE_A_BLOCK_READS:  # 0x00C0107C..0x00C01086
            raise ParseError(
                f"stage A read {index} block records without a +0x08 sentinel", reader.pos, True
            )
        offset, raw = reader.take(BLOCK_SIZE)
        block = Block.from_bytes(raw)
        parsed = ParsedBlock("A", index, offset, block,
                             entry_pointer=TABLE_A_ENTRIES + sum(b.read_slots for b in stage_a) * ENTRY_SIZE)
        stage_a.append(parsed)
        if block.is_terminator:  # 0x00C01034 -> 0x00C01098
            parsed.entry_pointer = 0  # 0x00C010AE: str.w r6,[r10]
            break
        index += 1
        r8 += 1  # 0x00C0103A
        while True:
            if r8 > STAGE_A_SLOTS:  # 0x00C01054: cmp.w r8,#0x41
                raise ParseError(f"stage A slot counter {r8} exceeds {STAGE_A_SLOTS:#x}", reader.pos, True)
            offset, raw = reader.take(ENTRY_SIZE)
            entry = unpack_entry(raw)
            parsed.entries.append(ParsedEntry(offset, entry))
            if entry.is_terminator:  # 0x00C01072 -> 0x00C01074
                break
            if entry.unit > UNIT_KEY_MAX:  # 0x00C01042: cmp.w r0,#0x900
                raise ParseError(f"stage A entry at {offset:#x} has unit id {entry.unit:#x}", offset, True)
            r8 += 1  # 0x00C01050

    # --- stage B: block ordinal table + per-unit block lists -----------------
    total = 0  # r9, accumulates (1 + entries) per block
    read_slots = 0  # r10 advance: every 0x14 record read, terminators included
    index = 0
    while True:
        if index + 1 > STAGE_B_BLOCK_READS:  # 0x00C0128C
            raise ParseError(f"stage B read {index} block records without a sentinel", reader.pos, True)
        offset, raw = reader.take(BLOCK_SIZE)
        block = Block.from_bytes(raw)
        parsed = ParsedBlock("B", index, offset, block,
                             entry_pointer=TABLE_B_ENTRIES + read_slots * ENTRY_SIZE, ordinal=index)
        stage_b.append(parsed)
        if block.is_terminator:  # 0x00C01120 -> 0x00C012A6
            parsed.entry_pointer = 0
            break
        if block.fc > STAGE_B_INDEX_MAX:  # 0x00C0112C
            raise ParseError(f"stage B block at {offset:#x} has +0x0C = {block.fc:#x}", offset, True)
        block_ordinals[block.fc] = index  # 0x00C01154: strh r6,[0x02579D00 + fc*2]
        per_block = 1  # 0x00C01182: mov.w r8,#1
        while True:
            if total + per_block > STAGE_B_SLOTS:  # 0x00C01252
                raise ParseError(f"stage B slot counter {total + per_block} exceeds {STAGE_B_SLOTS:#x}",
                                 reader.pos, True)
            if per_block > STAGE_B_BLOCK_SLOTS:  # 0x00C0125C
                raise ParseError(f"stage B block slot counter {per_block} exceeds {STAGE_B_BLOCK_SLOTS:#x}",
                                 reader.pos, True)
            offset, raw = reader.take(ENTRY_SIZE)
            entry = unpack_entry(raw)
            read_slots += 1
            parsed.entries.append(ParsedEntry(offset, entry))
            if entry.is_terminator:  # 0x00C01276
                break
            if entry.unit > UNIT_KEY_MAX:  # 0x00C0118C
                raise ParseError(f"stage B entry at {offset:#x} has unit id {entry.unit:#x}", offset, True)

            # 0x00C01192..0x00C011D4: append the block ordinal once, behind the previous one
            bucket = units.setdefault(entry.unit, [])
            if len(bucket) > UNIT_LIST_MAX:
                raise ParseError(f"unit {entry.unit:#x} already lists {len(bucket)} blocks", offset, True)
            if not bucket or bucket[-1] != index:
                bucket.append(index)
            # 0x00C011DA..0x00C01232: flagged-entry array and the bit-27 bookkeeping word
            if flag_count > FLAG_LIST_MAX - 1:
                raise ParseError(f"flagged entry counter {flag_count} exceeds {FLAG_LIST_MAX}", offset, True)
            if entry.flags & 0x40000000:
                flagged.append(entry.unit)
                flag_count += 1
                if flag27_count > FLAG27_MAX:
                    raise ParseError(f"bit-27 counter {flag27_count} exceeds {FLAG27_MAX}", offset, True)
                if entry.flags & 0x08000000:
                    flag27_word = flag27_count  # 0x0257B784 = 0x019D7E10 before the increment
                flag27_count += 1
            per_block += 1
        total += per_block
        index += 1
    return ParseResult(stage_a, stage_b, reader.pos, units, flagged, flag_count, flag27_count,
                       flag27_word, block_ordinals)


# --- group / member section (FUN_00C02BEE) --------------------------------


@dataclass
class GroupSection:
    groups: list[tuple[int, list[int]]]
    start: int
    terminator: int  # offset of the 0xFFFFFFFF group id
    cursor: int  # byte after the terminator record
    trailer_offset: int  # where the terminating group reads its 0x2C bytes
    trailer: bytes

    def member_pointers(self, base: int = GROUP_MEMBERS_BASE) -> list[int]:
        """Predicted `+0x04` word of each group record (`FUN_00C02BEE` at 0x00C02C16).

        The member cursor advances by four bytes per member *and* four bytes for the
        `0xFFFFFFFF` terminator, so a one-member group consumes 8 bytes.
        """
        out: list[int] = []
        cursor = base
        for _, ids in self.groups:
            out.append(cursor)
            cursor += 4 * (len(ids) + 1)
        return out


def parse_groups(data: bytes, start: int) -> GroupSection:
    pos = start
    groups: list[tuple[int, list[int]]] = []
    members = 0

    def u32(off: int) -> int:
        if off + 4 > len(data):
            raise ParseError("blob ends inside the group section", off, False)
        return struct.unpack_from("<I", data, off)[0]

    while True:
        if len(groups) >= GROUP_MAX:
            raise ParseError(f"more than {GROUP_MAX} group records", pos, False)
        group_id = u32(pos)
        pos += 8
        if group_id == SENTINEL:
            break
        ids: list[int] = []
        while True:
            member = u32(pos)
            pos += 4
            if member == SENTINEL:
                break
            ids.append(member)
            members += 1
            if members > GROUP_MEMBER_MAX:
                raise ParseError(f"more than {GROUP_MEMBER_MAX} members", pos, False)
        groups.append((group_id, ids))
    trailer_offset = pos + TRAILER_SIZE
    return GroupSection(groups, start, pos - 8, pos, trailer_offset, data[pos:trailer_offset])


# --- reporting -------------------------------------------------------------


def summarise(result: ParseResult, groups: GroupSection | None = None) -> dict:
    def block_json(block: ParsedBlock) -> dict:
        return {
            "stage": block.stage,
            "index": block.index,
            "offset": hex(block.offset),
            "f0": hex(block.block.f0),
            "f4": hex(block.block.f4),
            "f6": hex(block.block.f6),
            "f8": hex(block.block.f8),
            "fc": hex(block.block.fc),
            "payload_sha1": hashlib.sha1(block.block.payload).hexdigest(),
            "entries": [
                {
                    "offset": hex(item.offset),
                    "key": hex(item.entry.key),
                    "attr": hex(item.entry.attr),
                    "attr_lo": hex(item.entry.attr_lo),
                    "attr_hi": hex(item.entry.attr_hi),
                    "unit": hex(item.entry.unit),
                    "size": hex(item.entry.size),
                    "flags": hex(item.entry.flags),
                }
                for item in block.entries
            ],
        }

    out = {
        "stage_a": [block_json(b) for b in result.stage_a],
        "stage_b": [block_json(b) for b in result.stage_b],
        "stage_a_slots": result.stage_a_slots,
        "stage_a_entries": result.stage_a_entries,
        "stage_a_blocks": sum(1 for b in result.stage_a if not b.block.is_terminator),
        "stage_b_slots": result.stage_b_slots,
        "stage_b_blocks": sum(1 for b in result.stage_b if not b.block.is_terminator),
        "stage_b_entries": result.stage_b_entries,
        "units": len(result.units),
        "flagged": [hex(u) for u in result.flagged],
        "flag_count": result.flag_count,
        "flag27_count": result.flag27_count,
        "flag27_word": result.flag27_word,
        "cursor": hex(result.cursor),
    }
    if groups is not None:
        out["groups"] = {
            "start": hex(groups.start),
            "count": len(groups.groups),
            "members": sum(len(ids) for _, ids in groups.groups),
            "terminator": hex(groups.terminator),
            "cursor": hex(groups.cursor),
            "trailer": groups.trailer.decode("ascii", "replace"),
        }
    return out


def dump_text(data: bytes) -> str:
    result = parse(data)
    lines = [f"stream: {len(data):#x} bytes"]
    for stage, blocks in (("A", result.stage_a), ("B", result.stage_b)):
        lines.append(f"stage {stage}: {len(blocks)} block records")
        for block in blocks:
            b = block.block
            lines.append(
                f"  block {block.index} @{block.offset:#07x} +0={b.f0:#010x} +4={b.f4:#06x} "
                f"+6={b.f6:#06x} +8={b.f8:#010x} +c={b.fc:#06x} payload={b.payload[:8].hex()}.."
            )
            for item in block.entries:
                e = item.entry
                tag = " terminator" if e.is_terminator else ""
                lines.append(
                    f"    entry @{item.offset:#07x} key={e.key:#010x} attr={e.attr:#010x} "
                    f"({e.attr_lo:#06x}/{e.attr_hi:#06x}) unit={e.unit:#05x} size={e.size:#010x} "
                    f"flags={e.flags:#010x}{tag}"
                )
    lines.append(
        f"slots: stage A {result.stage_a_slots}/{STAGE_A_SLOTS}, "
        f"stage B {result.stage_b_slots}/{STAGE_B_SLOTS}"
    )
    if result.cursor < len(data):
        try:
            groups = parse_groups(data, result.cursor)
        except ParseError as exc:
            lines.append(f"group section at {result.cursor:#x}: {exc}")
        else:
            lines.append(
                f"group section: {len(groups.groups)} groups, "
                f"{sum(len(ids) for _, ids in groups.groups)} members, "
                f"@{groups.start:#x}..{groups.cursor:#x}, "
                f"trailer @{groups.cursor:#x}..{groups.trailer_offset:#x} {groups.trailer!r}"
            )
    return "\n".join(lines)


# --- CLI ------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="write a fixture")
    b.add_argument("out", type=Path)
    b.add_argument("--stage-a", action="store_true",
                   help="the captured stage-A part (block, 11 records, terminator, sentinel)")
    b.add_argument("--default", action="store_true",
                   help="full-shape fixture: captured stage A + modelled stage B + groups + trailer")
    b.add_argument("--groups", action="store_true",
                   help="append the observed group section and 0x2C trailer")
    d = sub.add_parser("dump", help="decode a stream")
    d.add_argument("file", type=Path)
    d.add_argument("--json", action="store_true")
    c = sub.add_parser("check", help="validate a stream")
    c.add_argument("file", type=Path)
    a = ap.parse_args(argv)

    if a.cmd == "build":
        if a.default:
            blob = build_default()
        elif a.stage_a:
            blob = build_stage_a()
        else:
            blob = build_minimal()
        if a.groups and not a.default:
            blob += build_groups(GROUPS) + TRAILER
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_bytes(blob)
        print(f"wrote {len(blob)} bytes to {a.out}")
        return 0

    data = a.file.read_bytes()
    if a.cmd == "dump":
        if a.json:
            result = parse(data)
            groups = parse_groups(data, result.cursor) if result.cursor < len(data) else None
            print(json.dumps(summarise(result, groups), indent=2))
        else:
            print(dump_text(data))
        return 0

    try:
        print(dump_text(data))
    except ParseError as exc:
        print(f"REJECTED: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
