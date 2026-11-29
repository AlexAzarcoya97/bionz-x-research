"""Runner for the ILCE-6700 co-processor machine (sony-a6700-cp).

Observer-free: no gdbstub, no monitor.  The machine is fail-closed, so a run ends
at the first unmapped access (exit 2, UNMAPPED line on stderr), at QEMU's own exit,
or at the hard wall timeout; only this runner's own process group is killed.

  python -m tools.research.a6700_cp_run <rundir> [--image PATH] [--timeout 20]
      [--mmio-stop on|off] [--cores 1..4] [--dump-klog [--dump-after 40]]
      [--no-hmp-sample] [--sample-interval 3] [--tomco PATH|none] [--backup PATH|none] [--trace-int]

--dump-klog opens a private HMP unix socket, and after --dump-after seconds
pmemsaves the tomco.txt boottime (0xC0000, 0x20000 B) and klog (0xE0000, 0x20000 B)
windows into the rundir, writes their printable strings to *.strings.txt and quits.

Default: `info registers -a` samples every --sample-interval (3 s) over a private
HMP socket (read-only), recorded as pc_samples/lr_samples; 3 identical samples on all
cores end the run early with verdict `stalled` (stop.kind = stalled). The QEMU process
group is killed on every exit path.

Writes stderr.log, stdout.log and summary.json into the new <rundir>.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from project_paths import PROJECT_ROOT
from tools.research.a6700_run import QBIN

DEFAULT_TOMCO = PROJECT_ROOT / "artifacts" / "a6700-boot" / "cp-fw" / "tomco.txt"
DEFAULT_BACKUP = Path(os.environ.get(
    "A6700_BACKUP", str(PROJECT_ROOT / "artifacts" / "a6700-boot" / "run" / "fat" / "Backup.bin")))
DEFAULT_IMAGE = PROJECT_ROOT / "artifacts" / "a6700-boot" / "cp-fw" / "cpapp-b.bin"
UNMAPPED = re.compile(
    r"a6700-cp: UNMAPPED (read|write) addr=(0x[0-9a-fA-F]+) size=(\d+) "
    r"val=0x[0-9a-fA-F]+ pc=(0x[0-9a-fA-F]+)")


def parse_stop(stderr_text: str) -> dict | None:
    """First UNMAPPED line as {kind, addr, size, pc}, or None."""
    m = UNMAPPED.search(stderr_text)
    if not m:
        return None
    return {"kind": m[1], "addr": m[2], "size": int(m[3]), "pc": m[4]}


# [O] tomco.txt: boottime_addr/size and klog_addr/size.
DUMP_WINDOWS = (("boottime", 0x000C0000, 0x20000), ("klog", 0x000E0000, 0x20000))


def dump_commands() -> list[str]:
    """Relative file names: QEMU runs with cwd=rundir (HMP echoes long lines slowly)."""
    return [f"pmemsave 0x{addr:x} {size} {name}.bin"
            for name, addr, size in DUMP_WINDOWS]


def extract_strings(data: bytes, min_len: int = 6) -> list[str]:
    return [m.group().decode("ascii") for m in re.finditer(
        rb"[\x20-\x7e]{%d,}" % min_len, data)]


def parse_regs(text: str) -> dict[int, dict[str, str]]:
    """{core: {pc, lr}} from `info registers -a` output (escape codes ignored)."""
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    return {int(m[1]): {"pc": m[3], "lr": m[2]} for m in re.finditer(
        r"CPU#(\d+).*?R14=([0-9a-f]{8}) R15=([0-9a-f]{8})", text, re.S)}


def parse_pcs(text: str) -> dict[int, str]:
    return {k: v["pc"] for k, v in parse_regs(text).items()}


def stalled(samples: list[dict]) -> bool:
    """True if the last 3 samples have identical PCs on every core (2 repeats)."""
    return len(samples) >= 3 and samples[-1] == samples[-2] == samples[-3]


def sample_regs(rundir: Path, cores: int) -> dict[int, dict[str, str]]:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(str(rundir / "hmp.sock"))
    s.recv(65536)  # banner
    s.sendall(b"info registers -a\n")
    out = ""
    while len(parse_regs(out)) < cores:
        out += s.recv(65536).decode(errors="replace")
    s.close()
    return parse_regs(out)


def dump_klog(rundir: Path) -> None:
    """One HMP connection: pmemsave both windows, wait for the files, then quit.

    a6700_run.hmp_command is not used: it can return on the banner prompt and
    close the socket before QEMU has read the command.
    """
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(str(rundir / "hmp.sock"))
    s.recv(65536)  # banner
    for cmd, (name, _, size) in zip(dump_commands(), DUMP_WINDOWS):
        s.sendall((cmd + "\n").encode())
        out, deadline = rundir / f"{name}.bin", time.time() + 30
        while not (out.exists() and out.stat().st_size == size):
            if time.time() > deadline:
                raise RuntimeError(f"pmemsave did not produce {out}")
            time.sleep(0.2)
    for name, _, _ in DUMP_WINDOWS:
        lines = extract_strings((rundir / f"{name}.bin").read_bytes())
        (rundir / f"{name}.strings.txt").write_text("\n".join(lines) + "\n")
    s.sendall(b"quit\n")
    s.close()


def trace_args(log: Path) -> list[str]:
    return ["-d", "int,guest_errors,cpu_reset", "-D", str(log)]


def build_cmd(image: Path, mmio_stop: str, cores: int = 4,
              monitor: Path | None = None, tomco: Path | None = None,
              uart: Path | None = None, trace_int: Path | None = None,
              backup: Path | None = None) -> list[str]:
    uart = uart or Path("/dev/null")
    return [str(QBIN), "-M", f"sony-a6700-cp,cp-image={image},mmio-stop={mmio_stop},cp-cores={cores}" + (f",tomco={tomco}" if tomco else "") + (f",backup={backup}" if backup else ""),
            "-smp", str(cores), "-display", "none", "-serial", f"file:{uart}", "-no-reboot",
            "-monitor", f"unix:{monitor.name},server,nowait" if monitor else "none",
            *(trace_args(trace_int) if trace_int else [])]


def run(args: argparse.Namespace) -> dict:
    rundir, image = Path(args.rundir).resolve(), Path(args.image).resolve()
    if rundir.exists():
        raise SystemExit(f"{rundir} exists; refusing to reuse a run directory")
    if not image.is_file():
        raise SystemExit(f"image not found: {image}")
    tomco = None if args.tomco in (None, "none") else Path(args.tomco).resolve()
    if tomco and not tomco.is_file():
        raise SystemExit(f"tomco not found: {tomco}")
    backup = None if args.backup in (None, "none") else Path(args.backup).resolve()
    if backup and not backup.is_file():
        raise SystemExit(f"backup not found: {backup}")
    if not QBIN.is_file():
        raise SystemExit(f"QEMU binary not found: {QBIN}")
    rundir.mkdir(parents=True)
    cmd = build_cmd(image, args.mmio_stop, args.cores,
                    rundir / "hmp.sock" if args.dump_klog or args.hmp_sample else None, tomco,
                    rundir / "cp-uart.log", rundir / "qemu.log" if args.trace_int else None, backup)
    pcs: list = []
    lrs: list = []
    verdict = "exited"
    t0 = time.time()
    with open(rundir / "stdout.log", "w") as out, open(rundir / "stderr.log", "w") as err:
        proc = subprocess.Popen(cmd, stdout=out, stderr=err, start_new_session=True,
                                cwd=rundir)
        status = None
        dumped = False
        try:
            while status is None:
                el = time.time() - t0
                if el >= args.timeout:
                    verdict, status = "timeout", f"timeout after {args.timeout} s (killed)"
                    break
                step = args.timeout - el
                if args.hmp_sample:
                    step = min(step, args.sample_interval)
                if args.dump_klog and not dumped:
                    step = min(step, max(args.dump_after - el, 0.05))
                try:
                    status = proc.wait(timeout=step)
                    break
                except subprocess.TimeoutExpired:
                    pass
                if args.hmp_sample:
                    try:
                        regs = sample_regs(rundir, args.cores)
                    except OSError:
                        regs = None  # QEMU is exiting
                    if regs:
                        pcs.append({str(k): v["pc"] for k, v in regs.items()})
                        lrs.append({str(k): v["lr"] for k, v in regs.items()})
                        if stalled(pcs):
                            verdict, status = "stalled", "stalled (killed)"
                            break
                if args.dump_klog and not dumped and time.time() - t0 >= args.dump_after:
                    dump_klog(rundir)
                    dumped = True
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)  # own child's group only
                proc.wait()
    stop = parse_stop((rundir / "stderr.log").read_text(errors="replace"))
    if verdict == "stalled" and stop is None:
        stop = {"kind": "stalled", "pcs": pcs[-1], "lrs": lrs[-1]}
    summary = {"exit_status": status, "verdict": verdict,
               "stop": stop, "lr_samples": lrs,
               "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
               "qemu_sha256": hashlib.sha256(QBIN.read_bytes()).hexdigest(),
               "cores": args.cores, "backup": str(backup) if backup else None,
               "backup_sha256": hashlib.sha256(backup.read_bytes()).hexdigest() if backup else None, "qemu_log": str(rundir / "qemu.log") if args.trace_int else None, "uart_log": str(rundir / "cp-uart.log"), "tomco": str(tomco) if tomco else None,
               "tomco_sha256": hashlib.sha256(tomco.read_bytes()).hexdigest() if tomco else None, "dump_klog": args.dump_klog, "pc_samples": pcs, "command": cmd}
    (rundir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("rundir")
    ap.add_argument("--image", default=str(DEFAULT_IMAGE))
    ap.add_argument("--timeout", type=float, default=20)
    ap.add_argument("--mmio-stop", choices=("on", "off"), default="on")
    ap.add_argument("--tomco", default=str(DEFAULT_TOMCO), help="tomco.txt path or none")
    ap.add_argument("--backup", default=str(DEFAULT_BACKUP), help="Backup.bin path or none")
    ap.add_argument("--cores", type=int, choices=range(1, 5), default=4)
    ap.add_argument("--dump-klog", action="store_true")
    ap.add_argument("--trace-int", action="store_true", help="-d int,guest_errors,cpu_reset")
    ap.add_argument("--hmp-sample", action=argparse.BooleanOptionalAction, default=True,
                    help="sample core PCs/LRs over HMP; 3 equal samples end the run as stalled")
    ap.add_argument("--sample-interval", type=float, default=3)
    ap.add_argument("--dump-after", type=float, default=40)
    s = run(ap.parse_args(argv))
    stop = s["stop"]
    if stop and "addr" in stop:
        what = f"stop {stop['kind']} addr={stop['addr']} size={stop['size']} pc={stop['pc']}"
    elif stop:
        what = f"stalled pcs={stop['pcs']}"
    else:
        what = "no UNMAPPED stop"
    print(f"{s['exit_status']}; verdict {s['verdict']}; {what}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
