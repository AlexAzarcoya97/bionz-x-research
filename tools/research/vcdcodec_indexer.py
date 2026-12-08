#!/usr/bin/env python3
"""Build the Phase-0 static map of the IMOLA codec image and its SABIN containers.

``vcd_firmware.bin`` is the MIPS32 little-endian codec-CPU image from the
CXD90045 codec partition (``nflasha15/codec``), loaded at KSEG0 ``0x80000000``.
It is a different CPU and a different image from the ARM ``av-cam.bin``. This
tool measures only facts a scanner can repeat:

* image identity (SHA-256, size, version string);
* candidate MIPS32 function starts from ``addiu $sp,$sp,-imm`` prologues,
  in-image ``JAL`` targets and the addresses pinned by E0815;
* ``JAL`` call edges, NUL-terminated printable strings, block-level regions and
  the ``lui``/``ori``/``addiu`` literals that form ``0xbf07_xxxx`` MMIO
  addresses;
* every ZIMA SABIN container in the sibling ``sabin/`` directory whose first
  word is the ``0x91130AAA`` magic, with its header name and first fields.

The output is a denominator, never progress. Items are seeded at state
``UNMAPPED`` except an address that E0815 pins exactly, which is ``LOCATED``.
The committed shard files under ``docs/vcdcodec-map/shards/`` are seeded from
the export this tool writes; a worker promotes an item only with evidence.

Usage::

    python -m tools.research.vcdcodec_indexer build \
        --vcd firmware/extracted_a6400/.../codec/vcd_firmware.bin \
        --sabin-dir firmware/extracted_a6400/.../sabin \
        --out artifacts/analysis/vcdcodec-map \
        --map-out artifacts/analysis/vcdcodec-map/tmp_shards
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import struct
from typing import Iterable

SCHEMA_VERSION = 1
IMAGE_BASE = 0x80000000
SABIN_MAGIC = 0x91130AAA
STATES = ("UNMAPPED", "LOCATED", "DECOMPILED", "SPEC_READY")
DEFAULT_BASE = "artifacts/analysis/vcdcodec-map"
DEFAULT_MAP_OUT = "artifacts/analysis/vcdcodec-map/tmp_shards"
PARSE_FAILURE_LIMIT = 0.20  # >20 % of magic-bearing containers may not parse
STRING_MIN = 6
BLOCK = 0x10000


@dataclass(frozen=True)
class Shard:
    id: str
    file: str
    title: str
    phase: str
    milestone: str


SHARDS: tuple[Shard, ...] = (
    Shard("C1A", "C1A_vcd_boot_runtime.json",
          "VCD image header, boot vectors and MIPS32 runtime", "C1", "IMOLA-1"),
    Shard("C1B", "C1B_exception_isr_tasks.json",
          "Exception/SPU-ISR dispatch, tasks and service primitives", "C1", "IMOLA-1"),
    Shard("C1C", "C1C_imola_mailbox_ipc.json",
          "ARM IMOLA<->VCD command mailbox and encoder open-parameter IPC", "C1", "IMOLA-1"),
    Shard("C2A", "C2A_avce_encoder_limits.json",
          "sa_avce encoder macroblock and height limits", "C2", "IMOLA-2"),
    Shard("C2B", "C2B_vbb_input_format.json",
          "VBB input/output format and BasebandConf.InputFormat path", "C2", "IMOLA-2"),
    Shard("C2C", "C2C_sps_pps_vui_framing.json",
          "H.264 SPS/PPS/VUI emission and frame framing", "C2", "IMOLA-2"),
    Shard("C2D", "C2D_codec_containers_adaptors.json",
          "Non-AVC codec containers and decode/encode adaptors", "C2", "IMOLA-2"),
    Shard("C2E", "C2E_venc_rate_vbv_gop.json",
          "VENC rate, VBV and GOP parameter setters", "C2", "IMOLA-2"),
    Shard("C9R", "C9R_residue.json",
          "Residue: unattributed containers, functions and strings", "C9", "none"),
)
SHARD_BY_ID = {shard.id: shard for shard in SHARDS}
SHARD_IDS = tuple(shard.id for shard in SHARDS)

EVIDENCE_TAGS = ("E0815", "E0877", "E9566", "map/vcdcodec", "handoff/OPEN_GATE",
                 "recipe/vcdcodec-phase0", "index/vcdcodec-scan")


# --------------------------------------------------------------------------- #
# Measured entities
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Region:
    kind: str
    start_va: int
    end_va: int
    size: int


@dataclass
class MipsFacts:
    path: str
    sha256: str
    size: int
    version: str
    regions: list[Region] = field(default_factory=list)
    functions: dict[int, set[str]] = field(default_factory=dict)
    calls: list[tuple[int, int, int]] = field(default_factory=list)  # site, caller, target
    strings: list[tuple[int, str]] = field(default_factory=list)
    mmio_literals: dict[int, int] = field(default_factory=dict)


@dataclass(frozen=True)
class SabinContainer:
    filename: str
    size: int
    header_name: str
    fields: tuple[int, ...]
    sha256: str


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- #
# SABIN containers
# --------------------------------------------------------------------------- #

def parse_sabin(data: bytes) -> tuple[str, tuple[int, ...]] | None:
    """Return ``(header_name, fields)`` for one ZIMA SABIN container, else None.

    The header is 32 bytes: magic ``0x91130AAA``, then 32-bit little-endian
    fields at +0x04..+0x1c, and a 12-byte printable name at +0x14..+0x1f. A
    container is accepted only when the magic, the minimum length and the name
    all agree; anything else is a parse failure, not a guess.
    """
    if len(data) < 0x20:
        return None
    if struct.unpack_from("<I", data, 0)[0] != SABIN_MAGIC:
        return None
    raw_name = data[0x14:0x20].split(b"\x00", 1)[0]
    if not raw_name or not all(0x20 <= byte < 0x7F for byte in raw_name):
        return None
    try:
        name = raw_name.decode("ascii")
    except UnicodeDecodeError:
        return None
    fields = tuple(struct.unpack_from("<I", data, offset)[0]
                   for offset in (0x04, 0x08, 0x0C, 0x10, 0x18, 0x1C))
    return name, fields


def scan_sabin(directory: Path) -> tuple[list[SabinContainer], dict[str, int]]:
    """Scan a ``sabin/`` directory for magic-bearing containers.

    Returns the parsed containers and counts used by the report and the
    tripwire (total files, magic hits, parse failures, zma/avc subsets).
    """
    directory = Path(directory)
    if not directory.is_dir():
        raise SystemExit(f"sabin directory does not exist: {directory}")
    containers: list[SabinContainer] = []
    total = 0
    magic = 0
    zma = 0
    sa_avc = 0
    for path in sorted(p for p in directory.iterdir() if p.is_file()):
        total += 1
        if "zma" in path.name.lower():
            zma += 1
        if path.name.lower().startswith("sa_avc"):
            sa_avc += 1
        data = path.read_bytes()
        parsed = parse_sabin(data)
        if parsed is None:
            if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == SABIN_MAGIC:
                magic += 1
            continue
        magic += 1
        name, fields = parsed
        containers.append(SabinContainer(path.name, len(data), name, fields, _sha256(data)))
    failures = magic - len(containers)
    counts = {
        "total_files": total,
        "magic": magic,
        "header_valid": len(containers),
        "parse_fail": failures,
        "zma": zma,
        "sa_avc": sa_avc,
    }
    if magic and failures / magic > PARSE_FAILURE_LIMIT:
        raise SystemExit(
            f"{failures}/{magic} magic-bearing SABIN containers failed to parse "
            f"(> {PARSE_FAILURE_LIMIT:.0%}); refusing to index")
    return containers, counts


# --------------------------------------------------------------------------- #
# MIPS32 image scan
# --------------------------------------------------------------------------- #

def _read_version(data: bytes) -> str:
    match = re.search(rb"SW_VER_[0-9A-Za-z_.]+", data)
    if not match:
        return ""
    return match.group(0).decode("ascii", "replace")


def _display_path(path: Path) -> str:
    """Record a portable repository-relative path, never a host absolute path."""
    resolved = Path(path).resolve()
    for parent in resolved.parents:
        if (parent / ".git").exists():
            try:
                return resolved.relative_to(parent).as_posix()
            except ValueError:
                break
    return resolved.name


def _classify_block(chunk: bytes) -> str:
    if not chunk:
        return "empty"
    zero = chunk.count(0) / len(chunk)
    if zero >= 0.995:
        return "bss"
    printable = sum(1 for byte in chunk if 0x20 <= byte < 0x7F or byte in (9, 10, 13))
    if printable / len(chunk) >= 0.85:
        return "rodata"
    words = len(chunk) // 4
    hits = 0
    for index in range(words):
        word = struct.unpack_from("<I", chunk, index * 4)[0]
        if word == 0x03E00008:  # jr $ra
            hits += 1
        elif (word & 0xFFFF0000) == 0x27BD0000:  # addiu $sp,$sp,-imm
            hits += 1
        elif (word >> 26) == 3:  # jal
            hits += 1
    return "code" if hits >= 16 else "data"


def scan_image(data: bytes, path: Path) -> MipsFacts:
    """Measure regions, candidate functions, calls, strings and MMIO literals."""
    size = len(data)
    end_va = IMAGE_BASE + size
    facts = MipsFacts(path=_display_path(path), sha256=_sha256(data), size=size,
                      version=_read_version(data))

    for start in range(0, size, BLOCK):
        chunk = data[start:start + BLOCK]
        facts.regions.append(Region(_classify_block(chunk), IMAGE_BASE + start,
                                    min(IMAGE_BASE + start + len(chunk), end_va),
                                    len(chunk)))

    functions: dict[int, set[str]] = {}
    for index in range(size // 4):
        word = struct.unpack_from("<I", data, index * 4)[0]
        pc = IMAGE_BASE + index * 4

        if (word & 0xFFFF0000) == 0x27BD0000 and (word & 0xFFFF):
            functions.setdefault(pc, set()).add("prologue")
        if (word >> 26) == 3:
            target = ((pc + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
            if IMAGE_BASE <= target < end_va and target % 4 == 0:
                functions.setdefault(target, set()).add("jal_target")

    facts.functions = functions
    starts = sorted(functions)
    next_start = {va: (starts[i + 1] if i + 1 < len(starts) else end_va)
                  for i, va in enumerate(starts)}

    calls: list[tuple[int, int, int]] = []
    for index in range(size // 4):
        word = struct.unpack_from("<I", data, index * 4)[0]
        if (word >> 26) != 3:
            continue
        site = IMAGE_BASE + index * 4
        target = ((site + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        if not (IMAGE_BASE <= target < end_va and target % 4 == 0):
            continue
        caller = None
        for va in reversed(starts):
            if va <= site:
                caller = va
                break
        calls.append((site, caller if caller is not None else site, target))
    facts.calls = calls

    # lu i/ori and lui/addiu pairs that build a 0xbf07_xxxx MMIO address.
    mmio: dict[int, int] = {}
    for index in range(size // 4):
        word = struct.unpack_from("<I", data, index * 4)[0]
        if (word >> 26) != 15:  # lui
            continue
        rt = (word >> 16) & 0x1F
        hi = word & 0xFFFF
        for ahead in range(1, 9):
            if index + ahead >= size // 4:
                break
            other = struct.unpack_from("<I", data, (index + ahead) * 4)[0]
            if ((other >> 21) & 0x1F) != rt:
                continue
            low = other & 0xFFFF
            opcode = other >> 26
            if opcode == 13:  # ori
                address = (hi << 16) | low
            elif opcode == 9:  # addiu (sign-extended)
                address = ((hi << 16) + (low - 0x10000 if low & 0x8000 else low)) & 0xFFFFFFFF
            else:
                continue
            if 0xBF000000 <= address < 0xBF100000:
                mmio[address] = mmio.get(address, 0) + 1
            break
    facts.mmio_literals = mmio

    strings: list[tuple[int, str]] = []
    for match in re.finditer(rb"(?<=\x00)[\x20-\x7e]{%d,}(?=\x00)" % STRING_MIN, data):
        text = match.group(0)
        if len(text) > 240:
            text = text[:240]
        strings.append((IMAGE_BASE + match.start(), text.decode("ascii", "replace")))
    facts.strings = strings
    return facts


# --------------------------------------------------------------------------- #
# Seeded items (evidence and recipe derived, never inferred facts)
# --------------------------------------------------------------------------- #

# Every address below is pinned by E0815 (docs/evidence/0815-a6400-cxd90045-
# 10bit-pre-imola-donor-audit.md) or by the committed map source
# (git show map/vcdcodec:docs/map/sources/vcdcodec.toml). An item without a
# pinned address stays UNMAPPED; its goal is a question, not a result.
ANCHORS: tuple[dict[str, object], ...] = (
    {"id": "VBB_RX", "kind": "function", "address": 0x8000E6C0, "shard": "C2B",
     "goal": "Prove the VBB receive path beyond the recorded 0xbf075110/0xbf075100 "
             "writes and the 0xbf0751b0 gate: callers, branch tree and per-format hand-off.",
     "note": "E0815: VBB_RX writes independent input format and output/internal format; "
             "the 4:2:2->4:2:0 down-conversion runs only when InputFormat != 6 and "
             "0xbf075100 < 2."},
    {"id": "width-align", "kind": "function", "address": 0x8000E7F8, "shard": "C2B",
     "goal": "Recover the per-InputFormat line-alignment table (2/32/64) and every caller.",
     "note": "E0815 attributes the alignment of the InputFormat table to 0x8000e7f8."},
    {"id": "dead-bitdepth-helper", "kind": "function", "address": 0x8000E074, "shard": "C2B",
     "goal": "Confirm the helper is dead in shipped bodies and identify any build that reaches it.",
     "note": "E0815 counts 0 JAL and 0 pointer references, so no shipped path selects "
             "bit depth through it."},
    {"id": "start-param", "kind": "function", "address": 0x80118C98, "shard": "C1C",
     "goal": "Recover the encoder open-parameter struct shared with the ARM "
             "create_imola_enc_start_param (fields, offsets, width/height/chroma/bit depth).",
     "note": "E0815: codec-side counterpart at 0x80118c98 (ILCE-6400) and 0x80118ca4 "
             "(PXW-Z90) of the ARM routine."},
    {"id": "reg-input-format", "kind": "register", "address": 0xBF075110, "shard": "C2B",
     "goal": "Enumerate every writer, reader and accepted value of the independent input-format register.",
     "note": "E0815: BasebandConf input format; values 0..6 accepted, >=7 rejected with 0x301e."},
    {"id": "reg-output-format", "kind": "register", "address": 0xBF075100, "shard": "C2B",
     "goal": "Enumerate every writer, reader and accepted value of the output/internal-format register.",
     "note": "E0815: written independently of the input format; value 3 selects 10-bit 4:2:2 output."},
    {"id": "reg-downcon", "kind": "register", "address": 0xBF0751B0, "shard": "C2B",
     "goal": "Map the chroma down-conversion control and the exact conditions that enable it.",
     "note": "E0815: activates only when InputFormat != 6 and 0xbf075100 < 2."},
)

# Research questions from the Phase-0 recipe (not facts, no address). They seed
# the goal of an UNMAPPED item so a worker starts from a question, not a claim.
# The 3:2 items also cite the Open Gate handoff that sets their context.
QUESTIONS: tuple[dict[str, str], ...] = (
    {"id": "Q-C1A-1", "shard": "C1A",
     "goal": "Scope the VCD image header/boot vectors and MIPS32 runtime "
             "(sa_zima_startup_*, sa_smod, sa_replacer): entry sequence, load map and relocation."},
    {"id": "Q-C1B-1", "shard": "C1B",
     "goal": "Scope exception/SPU-ISR dispatch, task and IPC primitives (including sa_aes_sha2) "
             "and which handlers serve VBB/IMOLA commands."},
    {"id": "Q-C1C-1", "shard": "C1C",
     "goal": "Map the ARM IMOLA<->VCD command mailbox: ring/queue framing, request/response "
             "headers, ownership and acknowledgement."},
    {"id": "Q-C1C-2", "shard": "C1C",
     "goal": "Recover the encoder open-parameter struct shared by ARM create_imola_enc_start_param "
             "and VCD 0x80118c98: field order, offsets and units.",
     "sources": ["recipe/vcdcodec-phase0", "E0815"]},
    {"id": "Q-C1C-3", "shard": "C1C",
     "goal": "Enumerate the MIPS32 KSEG0 dispatch tables (command id -> handler, function "
             "pointers) and their static/virtual targets."},
    {"id": "Q-C2A-1", "shard": "C2A",
     "goal": "Determine the sa_avce_* encoder macroblock and maximum-height limits "
             "(slice/MB row bounds, level constraints) and where they are enforced."},
    {"id": "Q-C2A-2", "shard": "C2A",
     "goal": "Establish whether a 3:2 Open Gate frame (HD 1996x1332 or 6000x4000 -> 3840x2160) "
             "is accepted by the sa_avce_* limits or clamped/rejected.",
     "sources": ["recipe/vcdcodec-phase0", "handoff/OPEN_GATE"]},
    {"id": "Q-C2B-1", "shard": "C2B",
     "goal": "Beyond VBB_RX, map the BasebandConf.InputFormat dispatch 0..6, output/internal "
             "format selection and the 0xbf0751b0 gate across the image.",
     "sources": ["recipe/vcdcodec-phase0", "E0815"]},
    {"id": "Q-C2C-1", "shard": "C2C",
     "goal": "Locate the H.264 SPS/PPS/VUI emission path and recover how pic_height_in_map_units, "
             "frame_cropping and the VUI aspect flags are written."},
    {"id": "Q-C2C-2", "shard": "C2C",
     "goal": "Determine how a 3:2 Open Gate aspect is signalled (SPS/VUI or container only) and "
             "whether frame_cropping describes the 3:2 canvas.",
     "sources": ["recipe/vcdcodec-phase0", "handoff/OPEN_GATE"]},
    {"id": "Q-C2D-1", "shard": "C2D",
     "goal": "Scope the non-AVC codec containers (JPEG, AAC/AC3/LPCM/DD51 audio, A3D/A3E, SEG) "
             "and their decode/encode adaptor command paths."},
    {"id": "Q-C9R-1", "shard": "C9R",
     "goal": "Triage the residue: image-processing SABIN containers and unattributed MIPS "
             "functions/strings not claimed by C1/C2 shards."},
)

CODEC_CONTAINER_PREFIXES = (
    "sa_aaclc", "sa_ac3", "sa_bd_lpcmenc", "sa_pcmcc", "sa_zma_lpcmdec", "sa_dd51enc",
    "sa_integdec", "sa_integenc", "sa_jpeg_", "sa_avcd_", "sa_seg",
)


def assign_container(filename: str) -> str:
    """Conservative Phase-0 routing by filename; a worker may overrule it."""
    name = filename.lower()
    if name.startswith("sa_avce_"):
        return "C2A"
    if name.startswith(("sa_zima_startup", "sa_smod", "sa_replacer")):
        return "C1A"
    if name.startswith("sa_aes_sha2"):
        return "C1B"
    if name.startswith(CODEC_CONTAINER_PREFIXES):
        return "C2D"
    return "C9R"


def _empty_coverage() -> dict[str, dict[str, int]]:
    return {
        "functions": {"total": 0, "unmapped": 0, "located": 0,
                      "decompiled": 0, "spec_ready": 0},
        "strings": {"total": 0, "unmapped": 0, "located": 0,
                    "decompiled": 0, "spec_ready": 0},
    }


def build_items(facts: MipsFacts, containers: Iterable[SabinContainer]
                ) -> tuple[dict[str, dict], dict[str, dict]]:
    """Return ``(items_by_shard, coverage_by_shard)`` for the Phase-0 skeleton."""
    items: dict[str, dict[str, list[dict]]] = {
        shard.id: {"anchors": [], "containers": [], "questions": []} for shard in SHARDS
    }
    in_image = set(facts.functions)
    for anchor in ANCHORS:
        address = int(anchor["address"])
        entry = {
            "id": anchor["id"],
            "kind": anchor["kind"],
            "address": f"{address:#010x}",
            "file_offset": (address - IMAGE_BASE
                            if IMAGE_BASE <= address < IMAGE_BASE + facts.size else None),
            "state": "LOCATED",
            "goal": anchor["goal"],
            "note": anchor["note"],
            "source": ["E0815"],
            "auto": {"address_pinned": True, "in_image": address in in_image,
                     "shard": anchor["shard"]},
        }
        items[str(anchor["shard"])]["anchors"].append(entry)

    for container in containers:
        shard = assign_container(container.filename)
        items[shard]["containers"].append({
            "id": container.filename,
            "kind": "container",
            "header_name": container.header_name,
            "size": container.size,
            "address": None,
            "state": "UNMAPPED",
            "goal": "Determine what this SABIN container implements and its command/data contract.",
            "note": f"Measured ZIMA SABIN container, header name {container.header_name}.",
            "source": ["index/vcdcodec-scan"],
            "auto": {"shard": shard, "magic": f"{SABIN_MAGIC:#010x}"},
        })

    for question in QUESTIONS:
        items[question["shard"]]["questions"].append({
            "id": question["id"],
            "kind": "question",
            "address": None,
            "state": "UNMAPPED",
            "goal": question["goal"],
            "note": "Research question seeded from the Phase-0 recipe; not a result.",
            "source": question.get("sources", ["recipe/vcdcodec-phase0"]),
            "auto": {"shard": question["shard"]},
        })

    coverage = {shard.id: _empty_coverage() for shard in SHARDS}
    coverage["C9R"]["functions"] = {"total": len(in_image), "unmapped": len(in_image),
                                    "located": 0, "decompiled": 0, "spec_ready": 0}
    coverage["C9R"]["strings"] = {"total": len(facts.strings), "unmapped": len(facts.strings),
                                  "located": 0, "decompiled": 0, "spec_ready": 0}
    for anchor in ANCHORS:
        address = int(anchor["address"])
        if anchor["kind"] != "function" or address not in in_image:
            continue
        shard = str(anchor["shard"])
        coverage[shard]["functions"]["total"] += 1
        coverage[shard]["functions"]["located"] += 1
        coverage["C9R"]["functions"]["total"] -= 1
        coverage["C9R"]["functions"]["unmapped"] -= 1
    return items, coverage


def build_shards(facts: MipsFacts, containers: Iterable[SabinContainer]) -> dict[str, dict]:
    """Build the full shard payloads (the same schema the committed docs use)."""
    items, coverage = build_items(facts, containers)
    payloads: dict[str, dict] = {}
    for shard in SHARDS:
        payloads[shard.id] = {
            "schema_version": SCHEMA_VERSION,
            "shard": shard.id,
            "title": shard.title,
            "phase": shard.phase,
            "milestone": shard.milestone,
            "owner": "unassigned",
            "status": "UNMAPPED",
            "scope": {kind: len(items[shard.id][kind])
                      for kind in ("anchors", "containers", "questions")},
            "items": items[shard.id],
            "coverage": coverage[shard.id],
            "notes": ["Generated by tools.research.vcdcodec_indexer; seeded from "
                      "E0815, the committed vcdcodec map source and the Phase-0 recipe."],
        }
    return payloads


def build_denominators(facts: MipsFacts, containers: list[SabinContainer],
                       counts: dict[str, int]) -> dict:
    items, _coverage = build_items(facts, containers)
    return {
        "schema_version": SCHEMA_VERSION,
        "image": {
            "path": facts.path,
            "sha256": facts.sha256,
            "size": facts.size,
            "base": f"{IMAGE_BASE:#010x}",
            "format": "MIPS32LE",
            "version": facts.version,
        },
        "sabin": counts,
        "denominators": {
            "anchors": sum(len(items[s]["anchors"]) for s in SHARD_IDS),
            "containers": sum(len(items[s]["containers"]) for s in SHARD_IDS),
            "questions": sum(len(items[s]["questions"]) for s in SHARD_IDS),
            "functions": len(facts.functions),
            "strings": len(facts.strings),
        },
        "items": {
            "anchors": [item["id"] for s in SHARD_IDS for item in items[s]["anchors"]],
            "containers": [item["id"] for s in SHARD_IDS for item in items[s]["containers"]],
            "questions": [item["id"] for s in SHARD_IDS for item in items[s]["questions"]],
        },
        "shards": {shard.id: {"title": shard.title, "phase": shard.phase,
                              "milestone": shard.milestone} for shard in SHARDS},
    }


# --------------------------------------------------------------------------- #
# SQLite and export
# --------------------------------------------------------------------------- #

SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE region(id INTEGER PRIMARY KEY, kind TEXT NOT NULL,
                    start_va INTEGER NOT NULL, end_va INTEGER NOT NULL,
                    size INTEGER NOT NULL);
CREATE TABLE function(va INTEGER PRIMARY KEY, size INTEGER NOT NULL,
                      origins TEXT NOT NULL);
CREATE TABLE call_edge(site_va INTEGER NOT NULL, caller_va INTEGER NOT NULL,
                       target_va INTEGER NOT NULL);
CREATE TABLE string(va INTEGER PRIMARY KEY, text TEXT NOT NULL);
CREATE TABLE mmio_literal(address INTEGER PRIMARY KEY, count INTEGER NOT NULL);
CREATE TABLE sabin(filename TEXT PRIMARY KEY, size INTEGER NOT NULL,
                   header_name TEXT NOT NULL, fields TEXT NOT NULL, shard TEXT NOT NULL,
                   sha256 TEXT NOT NULL);
CREATE TABLE anchor(id TEXT PRIMARY KEY, kind TEXT NOT NULL, address INTEGER NOT NULL,
                    file_offset INTEGER, shard TEXT NOT NULL, state TEXT NOT NULL,
                    source TEXT NOT NULL);
CREATE TABLE question(id TEXT PRIMARY KEY, shard TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX call_target ON call_edge(target_va);
CREATE INDEX sabin_shard ON sabin(shard);
"""


def write_database(facts: MipsFacts, containers: list[SabinContainer],
                   counts: dict[str, int], path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(path)
    try:
        connection.executescript(SCHEMA)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=OFF")
        starts = sorted(facts.functions)
        next_start = {va: (starts[i + 1] if i + 1 < len(starts) else IMAGE_BASE + facts.size)
                      for i, va in enumerate(starts)}
        connection.executemany("INSERT INTO meta VALUES (?,?)", [
            ("schema_version", str(SCHEMA_VERSION)),
            ("image_path", facts.path),
            ("image_sha256", facts.sha256),
            ("image_size", str(facts.size)),
            ("image_base", f"{IMAGE_BASE:#010x}"),
            ("image_format", "MIPS32LE"),
            ("image_version", facts.version),
            ("function_count", str(len(facts.functions))),
            ("string_count", str(len(facts.strings))),
            ("sabin_count", str(len(containers))),
            ("sabin_total_files", str(counts["total_files"])),
            ("sabin_magic", str(counts["magic"])),
            ("sabin_zma", str(counts["zma"])),
            ("sabin_sa_avc", str(counts["sa_avc"])),
            ("sabin_header_valid", str(counts["header_valid"])),
            ("sabin_parse_fail", str(counts["parse_fail"])),
        ])
        connection.executemany("INSERT INTO region VALUES (?,?,?,?,?)", [
            (index, region.kind, region.start_va, region.end_va, region.size)
            for index, region in enumerate(facts.regions)
        ])
        connection.executemany("INSERT INTO function VALUES (?,?,?)", [
            (va, next_start[va] - va, ",".join(sorted(facts.functions[va])))
            for va in starts
        ])
        connection.executemany("INSERT INTO call_edge VALUES (?,?,?)", facts.calls)
        connection.executemany("INSERT INTO string VALUES (?,?)", facts.strings)
        connection.executemany("INSERT INTO mmio_literal VALUES (?,?)",
                               sorted(facts.mmio_literals.items()))
        connection.executemany("INSERT INTO sabin VALUES (?,?,?,?,?,?)", [
            (c.filename, c.size, c.header_name,
             ",".join(f"{field:#010x}" for field in c.fields),
             assign_container(c.filename), c.sha256) for c in containers
        ])
        connection.executemany("INSERT INTO anchor VALUES (?,?,?,?,?,?,?)", [
            (a["id"], a["kind"], int(a["address"]),
             int(a["address"]) - IMAGE_BASE
             if IMAGE_BASE <= int(a["address"]) < IMAGE_BASE + facts.size else None,
             a["shard"], "LOCATED", ",".join(["E0815"])) for a in ANCHORS
        ])
        connection.executemany("INSERT INTO question VALUES (?,?,?)", [
            (q["id"], q["shard"], q["goal"]) for q in QUESTIONS
        ])
        connection.commit()
    finally:
        connection.close()


def write_tmp_shards(shards: dict[str, dict], map_out: Path) -> list[Path]:
    map_out = Path(map_out)
    map_out.mkdir(parents=True, exist_ok=True)
    written = []
    for shard in SHARDS:
        path = map_out / shard.file
        path.write_text(json.dumps(shards[shard.id], indent=2) + "\n", encoding="utf-8")
        written.append(path)
    return written


def write_denominators(denominators: dict, out: Path) -> Path:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "denominators.json"
    path.write_text(json.dumps(denominators, indent=2) + "\n", encoding="utf-8")
    return path


def write_report(facts: MipsFacts, containers: list[SabinContainer],
                 counts: dict[str, int], denominators: dict, out: Path) -> Path:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "index_report.md"
    kind_totals: dict[str, int] = {}
    for region in facts.regions:
        kind_totals[region.kind] = kind_totals.get(region.kind, 0) + region.size
    lines = [
        "# vcd_firmware.bin static index - Phase 0",
        "",
        f"- sha256 `{facts.sha256}`",
        f"- size {facts.size:,} B, MIPS32LE, KSEG0 base `{IMAGE_BASE:#010x}`",
        f"- version `{facts.version}`",
        f"- {len(facts.functions):,} candidate functions, {len(facts.calls):,} JAL edges, "
        f"{len(facts.strings):,} NUL-terminated strings, {len(facts.mmio_literals):,} "
        "`0xbf07_xxxx` literals",
        f"- {counts['magic']} ZIMA SABIN containers (magic `{SABIN_MAGIC:#010x}`) of "
        f"{counts['total_files']} files; {counts['zma']} zma-named, "
        f"{counts['sa_avc']} sa_avc*, {counts['header_valid']} header-valid, "
        f"{counts['parse_fail']} parse failures",
        "",
        "## Measured regions",
        "",
        "| Kind | Size |",
        "| --- | ---: |",
    ]
    for kind, size in sorted(kind_totals.items()):
        lines.append(f"| {kind} | {size:,} B |")
    lines += [
        "",
        "## Denominators",
        "",
        "| Kind | Count |",
        "| --- | ---: |",
    ]
    for kind, value in denominators["denominators"].items():
        lines.append(f"| {kind} | {value:,} |")
    lines += [
        "",
        "A count here is a denominator, never progress. Candidate functions come from "
        "`addiu $sp,$sp,-imm` prologues, in-image `JAL` targets and the E0815 anchors; "
        "MIPS data tables can decode as instructions, so every start is a candidate.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _guard_output(*paths: Path) -> None:
    """Refuse to write generated data into ``docs/``."""
    for path in paths:
        resolved = Path(path).resolve()
        parts = resolved.parts
        if "docs" in parts:
            raise SystemExit(f"refusing to write generated output under docs/: {resolved}")


def cmd_build(args: argparse.Namespace) -> int:
    vcd = Path(args.vcd)
    sabin_dir = Path(args.sabin_dir)
    out = Path(args.out)
    map_out = Path(args.map_out)
    _guard_output(out, map_out)
    data = vcd.read_bytes()
    facts = scan_image(data, vcd)
    containers, counts = scan_sabin(sabin_dir)
    shards = build_shards(facts, containers)
    denominators = build_denominators(facts, containers, counts)
    write_database(facts, containers, counts, out / "vcdcodec_map.sqlite")
    write_tmp_shards(shards, map_out)
    write_denominators(denominators, out)
    write_report(facts, containers, counts, denominators, out)
    print(f"indexed {len(facts.functions)} functions, {len(facts.strings)} strings, "
          f"{counts['magic']} SABIN containers -> {out / 'vcdcodec_map.sqlite'}")
    print(f"tmp shards: {map_out}")
    print(f"denominators: {out / 'denominators.json'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="scan the image and SABIN containers, write the map")
    build.add_argument("--vcd", type=Path, required=True)
    build.add_argument("--sabin-dir", type=Path, required=True)
    build.add_argument("--out", type=Path, default=Path(DEFAULT_BASE))
    build.add_argument("--map-out", type=Path, default=Path(DEFAULT_MAP_OUT))
    build.set_defaults(func=cmd_build)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
