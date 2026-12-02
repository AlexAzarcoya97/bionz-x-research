"""pmemsave the E9306 candidate regions when a CP run reaches its known fault.

Read-only observer for the ILCE-6700 CP machine (``sony-a6700-cp``).  It connects
to the HMP unix socket that ``tools.research.a6700_cp_run`` exposes for a rundir,
repeats a ``pmemsave`` of the guest klog window (PA ``0x000E0000``, ``0x20000`` B)
and, once that window contains the CAM_INIT data-abort report (``pc: 0x002f95a6``,
E9297/E9300), ``pmemsave``s the named windows and exits.  The caller ends QEMU by
its exact PID; this tool never stops, resumes, snapshots or quits the guest - the
``a6700_fbdump.HmpClient`` allow-list refuses every command except ``pmemsave``.

  python -m tools.research.cp_dump_on_fault <rundir> [--watch 240] [--poll 0.5]
      [--signature "pc: 0x002f95a6"]
      [--window ADDR:SIZE:NAME ...]

Defaults are the E9306 windows (``0x022A0000:0x40000``, ``0x03610000:0x2000``).
Exit 0: fault seen, windows written as ``<NAME>.bin`` in the rundir (QEMU's cwd).
Exit 3: watch expired without the signature; the same windows are still written,
as ``late-<NAME>.bin``, so the receipt is not lost.

Hazards, documented rather than hidden: ``pmemsave`` is a host memory observer and
pauses the guest under the BQL for the length of the copy; at ``--poll 0.5`` each
poll copies ``0x20000`` B.  The signature is the firmware's own report text, so a
positive result means the report was written, not that the core has halted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from tools.research.a6700_fbdump import HmpClient

KLOG_NAME = "klog"
KLOG_ADDR = 0x000E0000
KLOG_SIZE = 0x20000
DEFAULT_SIGNATURE = b"pc: 0x002f95a6"
DEFAULT_WINDOWS = (("cpreg_a", 0x022A0000, 0x40000), ("cpreg_b", 0x03610000, 0x2000))


def parse_window(item: str) -> tuple[str, int, int]:
    try:
        addr, size, name = item.split(":")
    except ValueError:
        raise SystemExit(f"--window needs ADDR:SIZE:NAME: {item}") from None
    if not name.replace("_", "").replace("-", "").replace(".", "").isalnum():
        raise SystemExit(f"--window name must be a bare file name: {name}")
    return name, int(addr, 0), int(size, 0)


def save(client: HmpClient, rundir: Path, name: str, addr: int, size: int,
         prefix: str = "") -> dict:
    filename = f"{prefix}{name}.bin"
    client.command(f"pmemsave {addr:#x} {size} {filename}")
    path = rundir / filename  # QEMU's cwd is the rundir
    if not path.exists() or path.stat().st_size != size:
        raise SystemExit(f"pmemsave did not produce {path} with {size} bytes")
    data = path.read_bytes()
    return {"name": filename, "addr": f"{addr:#x}", "size": size,
            "sha256": hashlib.sha256(data).hexdigest()}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("rundir", help="the a6700_cp_run rundir that owns hmp.sock")
    ap.add_argument("--watch", type=float, default=240.0,
                    help="seconds to watch for the signature (default 240)")
    ap.add_argument("--poll", type=float, default=0.5,
                    help="seconds between klog pmemsave polls (default 0.5)")
    ap.add_argument("--signature", default=DEFAULT_SIGNATURE.decode(),
                    help="ASCII text to wait for in the klog window")
    ap.add_argument("--window", action="append", default=[], metavar="ADDR:SIZE:NAME",
                    help="extra pmemsave window (repeatable); defaults to the E9306 pair")
    args = ap.parse_args(argv)

    rundir = Path(args.rundir).resolve()
    sock = rundir / "hmp.sock"
    signature = args.signature.encode()
    windows = tuple(parse_window(w) for w in args.window) or DEFAULT_WINDOWS
    t0 = time.time()
    while not sock.exists():
        if time.time() - t0 > args.watch:
            print(json.dumps({"fault_seen": False, "error": f"no HMP socket {sock}"}))
            return 3
        time.sleep(0.1)

    client = HmpClient.connect(sock)
    seen = False
    try:
        while time.time() - t0 < args.watch:
            client.command(f"pmemsave {KLOG_ADDR:#x} {KLOG_SIZE} poll-klog.bin")
            data = (rundir / "poll-klog.bin").read_bytes()
            if len(data) == KLOG_SIZE and signature in data:
                seen = True
                time.sleep(0.3)  # let the exception report finish
                break
            time.sleep(args.poll)
        prefix = "" if seen else "late-"
        files = [save(client, rundir, KLOG_NAME, KLOG_ADDR, KLOG_SIZE, prefix)]
        files += [save(client, rundir, name, addr, size, prefix)
                  for name, addr, size in windows]
    finally:
        client.close()

    print(json.dumps({
        "rundir": str(rundir),
        "fault_seen": seen,
        "elapsed_s": round(time.time() - t0, 2),
        "signature": args.signature,
        "files": files,
    }, indent=2))
    return 0 if seen else 3


if __name__ == "__main__":
    sys.exit(main())
