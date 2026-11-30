"""CAM_INIT Backup overlay: a derived CP config-blob input (E9297 option A, E9300).

No measured Backup is ever written. ``make`` copies a measured base (mapB by default, the
E9218 patched file every CP run uses; or the stock file) and changes exactly the eight payload
bytes of BK4 map-A item ``0x00FA006C`` (module ``0xFA``, item ``0x6C``, type 8) from the
all-ones sentinel to ``0x5_00000000``. Window 0 of the CP window table at ``0x00CD0960``
translates that value to ``0x80000000``, which the QEMU model maps as RAM (``cp.memcfg3``).

``check`` is the static half of the acceptance: it reports whether the item's payload falls
in one of the four window records that ``FUN_0044C4D0`` loops over. It does not run QEMU and
does not show whether the MMU-walk gate (``FUN_005F278C``) accepts the translated address.
That is a runtime question (E9297 section 6).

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


def make_overlay(stock: bytes) -> tuple[bytes, dict]:
    """Return (overlay bytes, info). Refuses anything but the measured sentinel record."""
    info = locate_item(stock)
    if info["type"] != 8:
        raise ValueError(f"record type {info['type']} is not 8 (FUN_00BCCEDA accepts only 8)")
    if info["payload"] != SENTINEL:
        raise ValueError(f"payload is {info['payload'].hex(' ')}, not the all-ones sentinel; "
                         "refusing to overlay an unexpected value")
    off = info["payload_offset"]
    new = bytearray(stock)
    new[off:off + 8] = struct.pack("<Q", OVERLAY_VALUE)
    changed = [i for i in range(len(stock)) if stock[i] != new[i]]
    if changed != list(range(off, off + 8)):
        raise ValueError(f"overlay changes {len(changed)} bytes, not the 8 payload bytes")
    info = dict(info, changed_offset=off, changed_length=8,
                old=SENTINEL.hex(" "), new=struct.pack("<Q", OVERLAY_VALUE).hex(" "))
    return bytes(new), info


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


def diagnose(backup: bytes, cp_image: bytes) -> dict:
    info = locate_item(backup)
    value = _u64(backup, info["payload_offset"]) if info["type"] == 8 else 0
    hit = window_hit(value, read_windows(cp_image))
    return {**info, "payload": info["payload"].hex(" "), "value": value,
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
    base_path, out = Path(args.base).resolve(), Path(args.out).resolve()
    if out == base_path or out in (STOCK_BACKUP.resolve(), MAPB_BACKUP.resolve()):
        raise SystemExit("refusing to write the overlay over a measured Backup")
    if out.exists():
        raise SystemExit(f"{out} exists; refusing to overwrite")
    base = base_path.read_bytes()
    label = BASE_BACKUPS.get(sha256(base))
    if label is None:
        raise SystemExit(f"base sha256 {sha256(base)} is not a measured Backup "
                         f"({', '.join(BASE_BACKUPS)}); refusing")
    overlay, info = make_overlay(base)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "xb") as f:  # exclusive create
        f.write(overlay)
    print(f"base    sha256 {sha256(base)}  {label}  {base_path}")
    print(f"overlay sha256 {sha256(overlay)}  {out}")
    print(f"changed offset 0x{info['changed_offset']:x} length {info['changed_length']} "
          f"(record {info['record_bytes']} type {info['type']}): "
          f"{info['old']} -> {info['new']}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    backup = Path(args.backup).resolve().read_bytes()
    cp = Path(args.image).resolve().read_bytes()
    if sha256(cp) != CP_SHA256:
        raise SystemExit(f"CP image sha256 is not the measured {CP_SHA256}")
    d = diagnose(backup, cp)
    print(f"item 0x{MODULE:02X}{ITEM:02X} record {d['record_bytes']} off24 0x{d['off24']:x} "
          f"type {d['type']} payload {d['payload']} V=0x{d['value']:016x}")
    if d["window"] is None:
        print("window: none -> FUN_0044C4D0 takes the NULL path (str r1,[r0]) at 0x0044C536")
    else:
        w = d["window"]
        print(f"window: {w['index']} -> 0x{w['dst']:x}; NULL path not taken by this resolver")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make", help="write the overlay (new file, never a measured Backup)")
    m.add_argument("--base", default=str(MAPB_BACKUP),
                   help="measured Backup to derive from (stock or mapB; default mapB)")
    m.add_argument("--out", default=str(DEFAULT_OUT))
    m.set_defaults(func=_cmd_make)
    c = sub.add_parser("check", help="static window check of item 0xFA/0x6C")
    c.add_argument("backup")
    c.add_argument("--image", default=str(CP_IMAGE))
    c.set_defaults(func=_cmd_check)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
