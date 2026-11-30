"""CAM_INIT Backup overlay: derived CP config-blob inputs (E9297 option A, E9300, E9311/E9312).

No measured Backup is ever written. ``make`` copies a measured base (mapB by default, the
E9218 patched file every CP run uses; or the stock file) and changes exactly the eight payload
bytes of each selected BK4 map-A item (module ``0xFA``, type 8) from the all-ones sentinel:

- item ``0x6C`` -> ``0x5_00000000`` (E9297 option A). Window 0 of the CP window table at
  ``0x00CD0960`` translates that value to ``0x80000000``, which the QEMU model maps as RAM
  (``cp.memcfg3``).
- item ``0x7B`` -> ``0x8_09139000``. This is the map-B payload the same volume carries
  (E9311 sections 3.2/8: bytes ``00 90 13 09 08 00 00 00``, identical in all six full map-B
  copies). Window row 1 (src ``0x8_00000000``, dst 0, len ``0x80000000``) maps it to
  ``P = 0x09139000`` in CP DRAM. It is a measured value copied from the same store, not a
  chosen address. ``--items 6c,7b`` writes both in one overlay.

``check`` is the static half of the acceptance: it reports whether the item's payload falls
in one of the four window records. For ``0x6C`` the consumer is ``FUN_0044C4D0``; for
``0x7B`` it is ``IdtTopCheckSaVersion`` (``0x002F9550``), whose match path calls the
MMU-walk gate ``FUN_005F278C`` and then requires ``u16[P] == 0x003D``. It does not run QEMU
and does not show whether the gate accepts the translated address, nor what is at ``P``;
those are runtime questions (E9300 section 4, E9311 sections 6/9).

No camera, USB, SD, or service-mode access. Reads and writes only the paths it is given.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import struct
import sys
from pathlib import Path

from project_paths import PROJECT_ROOT

STOCK_BACKUP = PROJECT_ROOT / "artifacts" / "a6700-boot" / "run" / "fat" / "Backup.bin"
MAPB_BACKUP = (PROJECT_ROOT / "artifacts" / "a6700-boot" / "analysis" / "cp-preload-smoke"
               / "Backup-mapB.bin")
CP_IMAGE = PROJECT_ROOT / "artifacts" / "a6700-boot" / "cp-fw" / "cpapp-b.bin"
DEFAULT_OUT = (PROJECT_ROOT / "artifacts" / "a6700-boot" / "analysis" / "caminit-overlay"
               / "Backup-caminit-overlay-mapB.bin")
DEFAULT_OUT_7B = (PROJECT_ROOT / "artifacts" / "a6700-boot" / "analysis" / "caminit-overlay"
                  / "Backup-caminit-overlay-6c7b-mapB.bin")

# [O] E9297 section 1: identities of the inputs the static check was measured on.
STOCK_SHA256 = "63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823"
# [O] E9218 section 1: mapB = stock with 8 bytes at file 0x70364 changed from {0x110C4000, 4}
# to {0x09A08E00, 8}. Every CP run since E9218 uses mapB, and CAM_INIT is reached only with it
# (E9300 section 3): the stock base aborts earlier in INIT1.
MAPB_SHA256 = "dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e"
# Measured bases accepted by `make`; the label is recorded in the output.
BASE_BACKUPS = {STOCK_SHA256: "stock", MAPB_SHA256: "mapB (E9218)"}
CP_SHA256 = "61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559"
STOCK_SIZE = 2351065

CP_BASE = 0x108000            # Ghidra address = file offset + CP_BASE (E9297 section 1)
WINDOW_TABLE = 0x00CD0960     # four 0x20-byte records (E9297 section 4)
WINDOW_COUNT = 4
MODULE, ITEM = 0xFA, 0x6C     # BK4 map-A item 0x00FA006C
SENTINEL = b"\xff" * 8        # the all-ones "absent" payload in the captured file [O]
OVERLAY_VALUE = 0x5_0000_0000  # window 0 src -> 0x80000000 (E9297 option A)
ITEM_7B = 0x7B
# [O] E9311 sections 3.2/8: the chained (map-B) block of the same volume carries
# 00 90 13 09 08 00 00 00 for item 0x00FA007B in all six full copies; window row 1 maps it to
# P = 0x09139000. Written here only as that measured alternative, never a chosen address.
OVERLAY_VALUE_7B = 0x8_09139000
# Each overlay item: BK4 module/item, the derived payload, and the consumer text `check` prints.
OVERLAY_ITEMS = {
    "6c": {"module": MODULE, "item": ITEM, "value": OVERLAY_VALUE,
           "null_path": "FUN_0044C4D0 takes the NULL path (str r1,[r0]) at 0x0044C536",
           "match_path": "NULL path not taken by this resolver"},
    "7b": {"module": MODULE, "item": ITEM_7B, "value": OVERLAY_VALUE_7B,
           "null_path": ("IdtTopCheckSaVersion (0x002F9550) takes the NULL path "
                         "(ldr r1,[r0]) at 0x002F95A6"),
           "match_path": ("IdtTopCheckSaVersion calls FUN_005F278C, then reads u16[P] "
                          "and requires 0x003D")},
}
DEFAULT_ITEMS = ("6c",)

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _u64(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def locate_item(backup: bytes, module: int = MODULE, item: int = ITEM) -> dict:
    """Locate a BK4 map-A item record and its payload (E9231 section 2.2, E9297 section 4).

    The first BK4 header must be at file offset 0 (magic at +0xC, E9297 section 1);
    otherwise the layout is not the one measured and the function refuses.
    """
    if backup[0xC:0x10] != b"BK4\x00":
        raise ValueError("Backup has no BK4 header at file offset 0 (magic at +0xC)")
    bk4 = 0
    count = _u32(backup, bk4 + 0x10)
    dent = bk4 + 0x100 + 6 * module
    n, first = _u16(backup, dent), _u32(backup, dent + 2)
    if item >= n:
        raise ValueError(f"item {item:#x} outside module {module:#x} directory (n={n:#x})")
    rec = bk4 + 0x100 + 6 * count + 6 * (first + item)
    w = _u32(backup, rec + 2)
    off24, typ = w & 0xFFFFFF, w >> 24
    payload = bk4 + off24
    return {"record_offset": rec, "record_bytes": backup[rec:rec + 6].hex(" "),
            "off24": off24, "type": typ, "payload_offset": payload,
            "payload": backup[payload:payload + 8]}


def _item_spec(name: str) -> dict:
    try:
        return OVERLAY_ITEMS[name]
    except KeyError:
        raise ValueError(f"unknown overlay item {name!r}; "
                         f"known: {', '.join(sorted(OVERLAY_ITEMS))}") from None


def parse_items(text: str) -> tuple[str, ...]:
    """``--items`` value: ``6c``, ``7b`` or ``6c,7b`` (order-free, no duplicates)."""
    names = tuple(part.strip().lower() for part in
                  text.replace("+", ",").split(",") if part.strip())
    if not names:
        raise SystemExit("--items needs at least one item (6c, 7b)")
    if len(set(names)) != len(names):
        raise SystemExit(f"--items names an item twice: {text}")
    for name in names:
        if name not in OVERLAY_ITEMS:
            raise SystemExit(f"unknown --items entry {name!r}; "
                             f"known: {', '.join(sorted(OVERLAY_ITEMS))}")
    return names


def make_overlay_items(stock: bytes,
                       names: tuple[str, ...] = DEFAULT_ITEMS) -> tuple[bytes, list[dict]]:
    """Return (overlay bytes, per-item info). Refuses anything but the measured sentinels.

    Every selected item must be a type-8 record holding the all-ones sentinel; each item's
    8-byte payload is replaced by its derived value. The changed byte set must be exactly the
    union of the selected payload ranges, so no other byte of the measured base can move.
    """
    new = bytearray(stock)
    infos, ranges = [], []
    for name in names:
        spec = _item_spec(name)
        info = locate_item(stock, spec["module"], spec["item"])
        if info["type"] != 8:
            raise ValueError(f"item {name}: record type {info['type']} is not 8 "
                             "(FUN_00BCCEDA accepts only 8)")
        if info["payload"] != SENTINEL:
            raise ValueError(f"item {name}: payload is {info['payload'].hex(' ')}, not the "
                             "all-ones sentinel; refusing to overlay an unexpected value")
        off = info["payload_offset"]
        payload = struct.pack("<Q", spec["value"])
        new[off:off + 8] = payload
        ranges.append((off, off + 8))
        infos.append(dict(info, item_name=name, item=spec["item"],
                          changed_offset=off, changed_length=8,
                          old=SENTINEL.hex(" "), new=payload.hex(" ")))
    ranges.sort()
    for (_, end), (start, _) in zip(ranges, ranges[1:]):
        if start < end:
            raise ValueError(f"overlay items overlap at 0x{start:x}")
    changed = [i for i in range(len(stock)) if stock[i] != new[i]]
    if changed != [i for start, end in ranges for i in range(start, end)]:
        raise ValueError(f"overlay changes {len(changed)} bytes, not the "
                         f"{sum(end - start for start, end in ranges)} payload bytes")
    return bytes(new), infos


def make_overlay(stock: bytes) -> tuple[bytes, dict]:
    """Single-item (0x6C) overlay, the E9300 behaviour and output."""
    overlay, infos = make_overlay_items(stock, ("6c",))
    return overlay, infos[0]


def read_windows(cp_image: bytes) -> list[tuple[int, int, int]]:
    """(src, length, dst) of the four records at 0xCD0960 (E9297 section 4)."""
    base = WINDOW_TABLE - CP_BASE
    out = []
    for i in range(WINDOW_COUNT):
        r = base + 0x20 * i
        out.append((_u64(cp_image, r), _u64(cp_image, r + 0x18), _u64(cp_image, r + 8)))
    return out


def window_hit(value: int, windows: list[tuple[int, int, int]]) -> tuple[int, int] | None:
    for i, (src, length, dst) in enumerate(windows):
        if src <= value < src + length:
            return i, value - src + dst
    return None


def diagnose(backup: bytes, cp_image: bytes, name: str = "6c") -> dict:
    spec = _item_spec(name)
    info = locate_item(backup, spec["module"], spec["item"])
    value = _u64(backup, info["payload_offset"]) if info["type"] == 8 else 0
    hit = window_hit(value, read_windows(cp_image))
    return {**info, "item_name": name, "payload": info["payload"].hex(" "), "value": value,
            "window": None if hit is None else {"index": hit[0], "dst": hit[1]}}


def verify_overlay_pin(path: Path | str | None, sha: str | None,
                       stock: Path = STOCK_BACKUP) -> Path | None:
    """Fail-closed check of ``--cp-backup-overlay`` / ``--cp-backup-overlay-sha256``.

    Both or neither: an overlay needs a pinned hash, and a pin without an overlay is refused.
    The overlay must be a different file from the stock Backup, and its path must not contain
    ',' or ';' (it is embedded in the QEMU option string).
    """
    if path is None and sha is None:
        return None
    if path is None or sha is None:
        raise SystemExit("--cp-backup-overlay and --cp-backup-overlay-sha256 must be given together")
    if not _SHA256_RE.fullmatch(sha):
        raise SystemExit(f"--cp-backup-overlay-sha256 must be 64 lowercase hex digits: {sha}")
    p = Path(path).resolve()
    if "," in str(p) or ";" in str(p):
        raise SystemExit(f"--cp-backup-overlay path must not contain ',' or ';': {p}")
    if p in (stock.resolve(), MAPB_BACKUP.resolve()):
        raise SystemExit("--cp-backup-overlay must not be a measured Backup (stock or mapB)")
    if not p.is_file():
        raise SystemExit(f"--cp-backup-overlay not found: {p}")
    actual = sha256(p.read_bytes())
    if actual != sha:
        raise SystemExit(f"--cp-backup-overlay sha256 mismatch: pinned {sha}, file {actual}")
    return p


def _cmd_make(args: argparse.Namespace) -> int:
    names = parse_items(args.items)
    base_path = Path(args.base).resolve()
    out = (Path(args.out).resolve() if args.out
           else (DEFAULT_OUT_7B if "7b" in names else DEFAULT_OUT))
    if out == base_path or out in (STOCK_BACKUP.resolve(), MAPB_BACKUP.resolve()):
        raise SystemExit("refusing to write the overlay over a measured Backup")
    if out.exists():
        raise SystemExit(f"{out} exists; refusing to overwrite")
    base = base_path.read_bytes()
    base_sha = sha256(base)
    label = BASE_BACKUPS.get(base_sha)
    if label is None:
        raise SystemExit(f"base sha256 {base_sha} is not a measured Backup "
                         f"({', '.join(BASE_BACKUPS)}); refusing")
    print(f"base    sha256 {base_sha}  {label}  {base_path}")
    # When the base is the mapB file, show the stock file's identity too and verify both are
    # unchanged after the write. The synthetic-base tests patch BASE_BACKUPS, so this branch
    # reads no measured file there.
    stock_sha = None
    if base_sha == MAPB_SHA256 and STOCK_BACKUP.is_file():
        stock_sha = sha256(STOCK_BACKUP.read_bytes())
        if stock_sha != STOCK_SHA256:
            raise SystemExit(f"stock Backup sha256 is {stock_sha}, not the measured {STOCK_SHA256}")
        print(f"stock   sha256 {stock_sha}  {STOCK_BACKUP}")
    overlay, infos = make_overlay_items(base, names)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "xb") as f:  # exclusive create
        f.write(overlay)
    print(f"overlay sha256 {sha256(overlay)}  {out}")
    for info in infos:
        print(f"changed offset 0x{info['changed_offset']:x} length {info['changed_length']} "
              f"(record {info['record_bytes']} type {info['type']}): "
              f"{info['old']} -> {info['new']}")
    if sha256(base_path.read_bytes()) != base_sha:
        raise SystemExit(f"base {base_path} changed during the overlay write")
    print(f"base unchanged sha256 {base_sha}  {base_path}")
    if stock_sha is not None:
        if sha256(STOCK_BACKUP.read_bytes()) != stock_sha:
            raise SystemExit(f"stock {STOCK_BACKUP} changed during the overlay write")
        print(f"stock unchanged sha256 {stock_sha}  {STOCK_BACKUP}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    name = args.item
    spec = _item_spec(name)
    backup = Path(args.backup).resolve().read_bytes()
    cp = Path(args.image).resolve().read_bytes()
    if sha256(cp) != CP_SHA256:
        raise SystemExit(f"CP image sha256 is not the measured {CP_SHA256}")
    d = diagnose(backup, cp, name)
    print(f"item 0x{spec['module']:02X}{spec['item']:02X} record {d['record_bytes']} "
          f"off24 0x{d['off24']:x} type {d['type']} payload {d['payload']} "
          f"V=0x{d['value']:016x}")
    if d["window"] is None:
        print(f"window: none -> {spec['null_path']}")
    else:
        w = d["window"]
        print(f"window: {w['index']} -> 0x{w['dst']:x}; {spec['match_path']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make", help="write the overlay (new file, never a measured Backup)")
    m.add_argument("--base", default=str(MAPB_BACKUP),
                   help="measured Backup to derive from (stock or mapB; default mapB)")
    m.add_argument("--out", default=None,
                   help="output path (default: the E9300 mapB name, or the 6c7b name "
                        "when --items includes 7b)")
    m.add_argument("--items", default=",".join(DEFAULT_ITEMS),
                   help="BK4 map-A items to overlay: 6c, 7b or 6c,7b (default 6c)")
    m.set_defaults(func=_cmd_make)
    c = sub.add_parser("check", help="static window check of item 0xFA/0x6C or 0xFA/0x7B")
    c.add_argument("backup")
    c.add_argument("--item", choices=sorted(OVERLAY_ITEMS), default="6c")
    c.add_argument("--image", default=str(CP_IMAGE))
    c.set_defaults(func=_cmd_check)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
