#!/usr/bin/env python3
"""Structural decoder for the ``sabin/idt_cam.bin`` container (map shard D1A).

The decoder reads only bytes. It names header words by the arithmetic role
they play in the file (a length, an offset, a copy of another word) and checks
every role against every section. It does not name what the payload code does,
which processor runs it, or where a loader places it: those need a consumer,
and no consumer has been decoded.

Layout checked here (all words little-endian 32-bit):

* The file is a top block at offset 0, 37 sections and a 68-slot directory.
  Header word ``+0x1C`` is the directory offset and ``+0x18`` is the end of
  the directory, which is also the file size.
* Every block (the top block and each section) starts with a header region of
  ``+0x10`` bytes. Inside it, ``+0x20``/``+0x24`` give the offset and length of
  a segment table. The payload follows the header region.
* Three header classes exist, told apart by the high half of word ``+0x00``:
  ``0xB03B`` (top block only), ``0xB033`` (class A) and ``0xB01F`` (class B).
* The segment table is ``(0, attr0)``, then for each segment a size
  descriptor pair followed by ``(next_start, next_attr)``. The list ends when
  ``next_attr`` is ``0x40000000``; one ``(0, 0)`` pair follows.
* A descriptor with bit 31 clear stores ``size - 1`` in bits 16..30 of both
  words, with ``0x4000`` set in the low half of the first word only. A
  descriptor with bit 31 set stores ``size - 1`` in bits 16..30 of the first
  word, and ``size / 3 - 1`` in bits 16..29 of the second word with
  ``0x40000000 | 0x0200`` set.
* Segment starts are cumulative sums of the segment sizes. The block length
  is the header region plus all segment sizes, rounded up to 16 bytes. The
  block is followed by ``0x2E`` fill bytes up to the next 0x80 boundary.

Usage::

    python -m tools.research.idt_cam_container <idt_cam.bin> [--json OUT]

The command exits 2 when the input identity or any invariant fails.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

IDT_SIZE = 176528
IDT_SHA256 = "d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92"
DIRECTORY_SLOTS = 68
BLOCK_ALIGN = 0x80
LENGTH_ALIGN = 0x10
FILL_BYTE = 0x2E
TERMINATOR_ATTR = 0x40000000
MAGIC_LOW = 0x003D
CLASS_BY_MAGIC_HIGH = {0xB03B: "top", 0xB033: "A", 0xB01F: "B"}
WORD1_LOW = {"top": 0x3442, "A": 0x3442, "B": 0x3452}
# Words +0x28 and +0x2C: constant per class (measured, meaning unknown).
WORD10 = {"top": 0x7800, "A": 0x7800, "B": 0x0}
WORD11 = 0x682
TAIL_SLOT_WORD = 8


class ContainerError(ValueError):
    """Raised when the input does not match the decoded layout."""


def _words(raw: bytes, offset: int, count: int) -> list[int]:
    if offset < 0 or offset + count * 4 > len(raw):
        raise ContainerError(f"read of {count} words at {offset:#x} is out of range")
    return list(struct.unpack_from(f"<{count}I", raw, offset))


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def decode_descriptor(first: int, second: int) -> dict:
    """Return the size and kind of one segment-size descriptor pair."""
    if first & 0x80000000:
        size = ((first >> 16) & 0x7FFF) + 1
        if first & 0xFFFF != 0x4000:
            raise ContainerError(f"descriptor {first:#x}: low half is not 0x4000")
        if second & 0xC000FFFF != 0x40000200:
            raise ContainerError(f"descriptor {second:#x}: flag bits differ")
        units = ((second >> 16) & 0x3FFF) + 1
        if units * 3 != size:
            raise ContainerError(
                f"descriptor {first:#x}/{second:#x}: {units} x 3 != {size}")
        return {"kind": 2, "size": size, "units_of_3": units}
    if first != second | 0x4000 or second & 0xFFFF:
        raise ContainerError(f"descriptor {first:#x}/{second:#x}: kind-1 form differs")
    return {"kind": 1, "size": (second >> 16) + 1}


def decode_segment_table(words: list[int]) -> dict:
    """Decode a segment table given as a list of words."""
    if len(words) < 6 or len(words) % 4 != 0:
        raise ContainerError(f"segment table of {len(words)} words has a bad length")
    if words[0] != 0:
        raise ContainerError("segment table does not start at offset 0")
    segments = []
    start, attr = 0, words[1]
    index = 2
    while True:
        if index + 4 > len(words):
            raise ContainerError("segment table has no terminator")
        descriptor = decode_descriptor(words[index], words[index + 1])
        segments.append({"start": start, "attr": attr, **descriptor})
        next_start, next_attr = words[index + 2], words[index + 3]
        index += 4
        if next_attr == TERMINATOR_ATTR:
            terminator = next_start
            break
        if next_start != start + descriptor["size"]:
            raise ContainerError(
                f"segment start {next_start:#x} != {start:#x} + {descriptor['size']:#x}")
        start, attr = next_start, next_attr
    if words[index:] != [0, 0]:
        raise ContainerError("segment table does not end with one (0, 0) pair")
    return {
        "segments": segments,
        "terminator": terminator,
        "payload_size": sum(segment["size"] for segment in segments),
    }


def decode_block(raw: bytes, offset: int, slot: int, end: int) -> dict:
    """Decode and check one block (the top block or one section)."""
    header = _words(raw, offset, 20)
    if header[0] & 0xFFFF != MAGIC_LOW:
        raise ContainerError(f"block {offset:#x}: low half of word 0 is not 0x003D")
    kind = CLASS_BY_MAGIC_HIGH.get(header[0] >> 16)
    if kind is None or (kind == "top") != (offset == 0):
        raise ContainerError(f"block {offset:#x}: unexpected class word {header[0]:#x}")
    if header[2] != 0x20000004 | (slot << 8):
        raise ContainerError(f"block {offset:#x}: word 2 {header[2]:#x} != slot tag")
    if header[1] & 0xFFFF != WORD1_LOW[kind]:
        raise ContainerError(f"block {offset:#x}: word 1 low half {header[1]:#x}")
    if header[10] != WORD10[kind] or header[11] != WORD11:
        raise ContainerError(f"block {offset:#x}: words 10/11 differ from class {kind}")
    region, length = header[4], header[5]
    table_offset, table_length = header[8], header[9]
    if table_offset + table_length > region:
        raise ContainerError(f"block {offset:#x}: segment table leaves header region")
    table_end = table_offset + table_length
    if kind == "B":
        if header[3] or any(header[12:16]):
            raise ContainerError(f"block {offset:#x}: class-B zero words are set")
    elif header[3] != length or header[12:16] != [table_end, table_end - 1] * 2:
        raise ContainerError(f"block {offset:#x}: class-{kind} copy words differ")
    table = decode_segment_table(_words(raw, offset + table_offset, table_length // 4))
    if length != _align(region + table["payload_size"], LENGTH_ALIGN):
        raise ContainerError(
            f"block {offset:#x}: length {length:#x} != align16({region:#x} + "
            f"{table['payload_size']:#x})")
    if end != _align(offset + length, BLOCK_ALIGN):
        raise ContainerError(f"block {offset:#x}: next block is not at the 0x80 boundary")
    if any(byte != FILL_BYTE for byte in raw[offset + length:end]):
        raise ContainerError(f"block {offset:#x}: fill after the block is not 0x2E")
    group_bits = header[1] >> 16
    expected_terminator = group_bits if kind == "B" else 1
    if table["terminator"] != expected_terminator:
        raise ContainerError(
            f"block {offset:#x}: terminator {table['terminator']:#x} != "
            f"{expected_terminator:#x}")
    if kind == "B" and header[16] != table["segments"][0]["attr"]:
        raise ContainerError(f"block {offset:#x}: word 16 != first segment attr")
    return {
        "slot": slot,
        "offset": offset,
        "class": kind,
        "word0": header[0],
        "group_bits": group_bits,
        "header_region": region,
        "length": length,
        "end": end,
        "fill": end - offset - length,
        "table_offset": table_offset,
        "table_length": table_length,
        **table,
        "header_words": header,
    }


def parse(raw: bytes, expected_size: int = IDT_SIZE) -> dict:
    """Decode the whole container; raise ContainerError on any mismatch."""
    if len(raw) != expected_size:
        raise ContainerError(f"size {len(raw)} != {expected_size}")
    top = _words(raw, 0, 32)
    file_end, directory = top[6], top[7]
    if file_end != len(raw) or directory + DIRECTORY_SLOTS * 4 != file_end:
        raise ContainerError("words 6/7 do not describe the directory at the file end")
    slots = _words(raw, directory, DIRECTORY_SLOTS)
    if slots[0] != 0:
        raise ContainerError("directory slot 0 is used")
    starts = sorted((value, slot) for slot, value in enumerate(slots) if value)
    if len({value for value, _ in starts}) != len(starts):
        raise ContainerError("two directory slots share an offset")
    order = [(0, 0)] + starts
    ends = [value for value, _ in starts] + [directory]
    blocks = [decode_block(raw, offset, slot, end)
              for (offset, slot), end in zip(order, ends)]
    top_block, sections = blocks[0], blocks[1:]
    union = 0
    for block in sections:
        union |= block["group_bits"]
    union |= 1  # the top block's own bit, shared with class A
    if top_block["group_bits"] != union:
        raise ContainerError(
            f"top group bits {top_block['group_bits']:#x} != union {union:#x}")
    top_attrs = [segment["attr"] for segment in top_block["segments"][1:]]
    if top[16:16 + len(top_attrs)] != top_attrs:
        raise ContainerError("top words 16.. do not list the top segment attrs")
    # The top block's last 12 header words are repeated at +0x40 in every
    # class-A block, except one word: (slot << 16) | group bits in class A and
    # the group-bit union in the top block.
    shared_tail = top[16 + len(top_attrs):32]
    if len(shared_tail) <= TAIL_SLOT_WORD or shared_tail[TAIL_SLOT_WORD] != union:
        raise ContainerError("top tail word 8 is not the group-bit union")
    for block in sections:
        if block["class"] != "A":
            continue
        words = _words(raw, block["offset"], 16 + len(shared_tail))[16:]
        expected = list(shared_tail)
        expected[TAIL_SLOT_WORD] = (block["slot"] << 16) | block["group_bits"]
        if words != expected:
            raise ContainerError(f"class-A block {block['offset']:#x}: tail block differs")
    return {
        "file_size": len(raw),
        "directory_offset": directory,
        "directory_used": len(starts),
        "class_counts": {kind: sum(1 for b in blocks if b["class"] == kind)
                         for kind in ("top", "A", "B")},
        "top_segment_attrs": top_attrs,
        "class_a_shared_words": len(shared_tail),
        "group_bits_union": union,
        "blocks": blocks,
    }


def summary(parsed: dict) -> dict:
    """Return a compact, JSON-ready view without the raw header words."""
    blocks = []
    for block in parsed["blocks"]:
        blocks.append({
            "slot": block["slot"],
            "offset": f"{block['offset']:#x}",
            "class": block["class"],
            "group_bits": f"{block['group_bits']:#x}",
            "header_region": f"{block['header_region']:#x}",
            "length": f"{block['length']:#x}",
            "fill": block["fill"],
            "segments": [
                {"start": f"{s['start']:#x}", "attr": f"{s['attr']:#x}",
                 "kind": s["kind"], "size": f"{s['size']:#x}"}
                for s in block["segments"]
            ],
        })
    return {key: value for key, value in parsed.items() if key != "blocks"} | {
        "top_segment_attrs": [f"{a:#x}" for a in parsed["top_segment_attrs"]],
        "group_bits_union": f"{parsed['group_bits_union']:#x}",
        "blocks": blocks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("idt", type=Path, help="path to idt_cam.bin (read only)")
    parser.add_argument("--json", type=Path, help="write the decoded summary here")
    args = parser.parse_args(argv)
    raw = args.idt.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != IDT_SHA256:
        print(f"identity mismatch: sha256 {digest}", file=sys.stderr)
        return 2
    try:
        parsed = parse(raw)
    except ContainerError as error:
        print(f"invariant failed: {error}", file=sys.stderr)
        return 2
    view = summary(parsed) | {"input": {"sha256": digest, "size": len(raw)}}
    text = json.dumps(view, indent=2) + "\n"
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(text, encoding="utf-8")
    counts = parsed["class_counts"]
    print(f"ok: {parsed['directory_used']} sections + top block; classes "
          f"top={counts['top']} A={counts['A']} B={counts['B']}; "
          f"segments={sum(len(b['segments']) for b in parsed['blocks'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
