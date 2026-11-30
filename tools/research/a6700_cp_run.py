"""Runner for the ILCE-6700 co-processor machine (sony-a6700-cp).

Observer-free: no gdbstub, no monitor.  The machine is fail-closed, so a run ends
at the first unmapped access (exit 2, UNMAPPED line on stderr), at QEMU's own exit,
or at the hard wall timeout; only this runner's own process group is killed.

  python -m tools.research.a6700_cp_run <rundir> [--image PATH] [--timeout 20]
      [--mmio-stop on|off] [--cores 1..4] [--loader] [--loader-exec]
      [--pcie-ep-respond] [--preload ADDR=PATH ...] [--dump-klog [--dump-after 40]]
      [--dump-mem ADDR:SIZE:NAME ...]
      [--no-hmp-sample] [--sample-interval 3] [--tomco PATH|none] [--backup PATH|none] [--trace-int]

--dump-klog opens a private HMP unix socket, and after --dump-after seconds
pmemsaves the tomco.txt boottime (0xC0000, 0x20000 B) and klog (0xE0000, 0x20000 B)
windows into the rundir, writes their printable strings to *.strings.txt and quits.
--dump-mem adds further pmemsave windows (repeatable); --loader maps the two 5 MiB
0xFE000000/0xFE800000 loader windows as RAM, and --preload adds reset-time blobs
there or inside DRAM. A preload inside the CP image patches the image buffer before
the image blob is registered; every other target is a reset-time blob after the
image and Backup. The guest may still zero a region during its own init (the
0x019D8070 registry is one such case).

--loader-exec is the AArch64 loader stage (docs/evidence/9244-a6700-cp-loader-exec.md): it passes
cp-loader=on,cp-loader-exec=on, so the machine resets cortex-a53 cores with EL3/EL2 at
0xFE049000 and aliases 0x8_00000000 over the first 256 MiB of DRAM. --cores selects
the core count (1..4, default 4); every core starts at the loader base and the loader
releases cores 2..4 through its own 0xFE005000 mailbox before all of them eret to
0x00108000. The image (--image, default cpapp-b.bin) is loaded there as the eret
target; --preload supplies loader_spi.bin, MIS.bin and the declared record fixtures.
--pcie-ep-respond adds cp-pcie-ep=respond, the declared AP-handshake stand-in at PA
0x00107F00 (answers JUMP 0x504D554A while it holds STBY 0x59425453) that the loader's
"CM:wait com fin" step waits on; it is off by default and needs --loader-exec.

--cp-timer-irq passes cp-timer-irq=on: the a6700-timer compare-match event on GIC
INTIDs 413..416 (the PBL timer channels 0..3 the image's static INTNO table names),
instead of plain storage that never produces a compare event. It is a delivery
contract only; the counter, the compare programming and the ISRs stay the guest's.
Default off, which keeps every earlier receipt's "no reload/irq" behaviour.

--cp-dma-window passes cp-dma-window=on: the two PL330/DMA330 controller pages
0xF1056000/0xF1057000 (4 KiB each) the entry-0x96 initialiser resets and probes, as
plain storage with reset 0 = idle. No command/descriptor execution and no completion
interrupt; the per-channel config page 0xF1058000 stays unmapped. Default off.

--cp-aif-window passes cp-aif-window=on: the single AIF/AIC port register page
0xF3411000 (4 KiB; port rows 6/16/30/32 of the image's own table at 0x010E391C) as
plain storage with reset 0. The first post-tsk_init MMIO is the read-modify-write of
+0x8 for port row 16 at 0x00B44894 (FUN_0076F654 -> 0x00B45542 -> 0x00B4486E). No port
status bit, clock gate, transfer or interrupt is modelled, and every other AIF port
page stays unmapped. Default off.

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


def dump_commands(extra: tuple[tuple[str, int, int], ...] = ()) -> list[str]:
    """Relative file names: QEMU runs with cwd=rundir (HMP echoes long lines slowly)."""
    return [f"pmemsave 0x{addr:x} {size} {name}.bin"
            for name, addr, size in DUMP_WINDOWS + extra]


def parse_dump_mem(items: list[str]) -> tuple[tuple[str, int, int], ...]:
    """``ADDR:SIZE:NAME`` entries for one extra HMP pmemsave window each."""
    out = []
    for item in items:
        try:
            addr, size, name = item.split(":")
        except ValueError:
            raise SystemExit(f"--dump-mem needs ADDR:SIZE:NAME: {item}") from None
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise SystemExit(f"--dump-mem name must match [A-Za-z0-9_.-]+: {item}")
        out.append((name, int(addr, 0), int(size, 0)))
    return tuple(out)


def parse_preload(items: list[str]) -> tuple[tuple[int, Path], ...]:
    """``ADDR=PATH`` entries loaded into guest RAM before reset."""
    out = []
    for item in items:
        addr, sep, path = item.partition("=")
        if not sep or not addr or not path:
            raise SystemExit(f"--preload needs ADDR=PATH: {item}")
        if "," in path or ";" in path:
            raise SystemExit(f"--preload path must not contain ',' or ';': {item}")
        out.append((int(addr, 0), Path(path).resolve()))
    return tuple(out)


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


def dump_klog(rundir: Path, extra: tuple[tuple[str, int, int], ...] = ()) -> None:
    """One HMP connection: pmemsave all windows, wait for the files, then quit.

    a6700_run.hmp_command is not used: it can return on the banner prompt and
    close the socket before QEMU has read the command.
    """
    windows = DUMP_WINDOWS + extra
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(str(rundir / "hmp.sock"))
    s.recv(65536)  # banner
    for cmd, (name, _, size) in zip(dump_commands(extra), windows):
        s.sendall((cmd + "\n").encode())
        out, deadline = rundir / f"{name}.bin", time.time() + 30
        while not (out.exists() and out.stat().st_size == size):
            if time.time() > deadline:
                raise RuntimeError(f"pmemsave did not produce {out}")
            time.sleep(0.2)
    for name, _, _ in windows:
        lines = extract_strings((rundir / f"{name}.bin").read_bytes())
        (rundir / f"{name}.strings.txt").write_text("\n".join(lines) + "\n")
    s.sendall(b"quit\n")
    s.close()


def trace_args(log: Path) -> list[str]:
    return ["-d", "int,guest_errors,cpu_reset", "-D", str(log)]


def build_cmd(image: Path, mmio_stop: str, cores: int = 4,
              monitor: Path | None = None, tomco: Path | None = None,
              uart: Path | None = None, trace_int: Path | None = None,
              backup: Path | None = None, loader: bool = False,
              preload: tuple[tuple[int, Path], ...] = (),
              loader_exec: bool = False,
              pcie_ep_respond: bool = False,
              timer_irq: bool = False,
              dma_window: bool = False,
              aif_window: bool = False) -> list[str]:
    uart = uart or Path("/dev/null")
    if loader_exec:
        # The loader stage needs its windows; every core resets at 0xFE049000 and
        # the loader releases cores 2..4 itself (cp-run-073+), so --cores is kept.
        loader = True
    opts = (f"sony-a6700-cp,cp-image={image},mmio-stop={mmio_stop},cp-cores={cores}"
            + (f",tomco={tomco}" if tomco else "")
            + (f",backup={backup}" if backup else "")
            + (",cp-loader=on" if loader else "")
            + (",cp-loader-exec=on" if loader_exec else "")
            + (",cp-pcie-ep=respond" if pcie_ep_respond else "")
            + (",cp-timer-irq=on" if timer_irq else "")
            + (",cp-dma-window=on" if dma_window else "")
            + (",cp-aif-window=on" if aif_window else ""))
    if preload:
        opts += ",cp-preload=" + ";".join(f"{addr:#x}={path}" for addr, path in preload)
    return [str(QBIN), "-M", opts,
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
    preload = parse_preload(getattr(args, "preload", []))
    for _, path in preload:
        if not path.is_file():
            raise SystemExit(f"preload not found: {path}")
    dumps = parse_dump_mem(getattr(args, "dump_mem", []))
    loader = getattr(args, "loader", False)
    loader_exec = getattr(args, "loader_exec", False)
    pcie_ep_respond = getattr(args, "pcie_ep_respond", False)
    timer_irq = getattr(args, "cp_timer_irq", False)
    dma_window = getattr(args, "cp_dma_window", False)
    aif_window = getattr(args, "cp_aif_window", False)
    cores = args.cores
    if loader_exec:
        loader = True
    if pcie_ep_respond and not loader_exec:
        raise SystemExit("--pcie-ep-respond needs --loader-exec")
    if not QBIN.is_file():
        raise SystemExit(f"QEMU binary not found: {QBIN}")
    rundir.mkdir(parents=True)
    cmd = build_cmd(image, args.mmio_stop, cores,
                    rundir / "hmp.sock" if args.dump_klog or args.hmp_sample else None, tomco,
                    rundir / "cp-uart.log", rundir / "qemu.log" if args.trace_int else None, backup,
                    loader, preload, loader_exec, pcie_ep_respond, timer_irq,
                    dma_window, aif_window)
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
                        regs = sample_regs(rundir, cores)
                    except OSError:
                        regs = None  # QEMU is exiting
                    if regs:
                        pcs.append({str(k): v["pc"] for k, v in regs.items()})
                        lrs.append({str(k): v["lr"] for k, v in regs.items()})
                        if stalled(pcs):
                            verdict, status = "stalled", "stalled (killed)"
                            break
                if args.dump_klog and not dumped and time.time() - t0 >= args.dump_after:
                    dump_klog(rundir, dumps)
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
               "cores": cores, "backup": str(backup) if backup else None,
               "backup_sha256": hashlib.sha256(backup.read_bytes()).hexdigest() if backup else None, "qemu_log": str(rundir / "qemu.log") if args.trace_int else None, "uart_log": str(rundir / "cp-uart.log"), "tomco": str(tomco) if tomco else None,
               "tomco_sha256": hashlib.sha256(tomco.read_bytes()).hexdigest() if tomco else None, "dump_klog": args.dump_klog, "pc_samples": pcs, "command": cmd,
               "loader": loader,
               "loader_exec": loader_exec,
               "pcie_ep_respond": pcie_ep_respond,
               "cp_timer_irq": timer_irq,
               "cp_dma_window": dma_window,
               "cp_aif_window": aif_window,
               "preload": [{"addr": f"{addr:#x}", "path": str(path),
                            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                           for addr, path in preload],
               "dump_mem": [{"name": name, "addr": f"{addr:#x}", "size": size}
                            for name, addr, size in dumps]}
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
    ap.add_argument("--dump-mem", action="append", default=[], metavar="ADDR:SIZE:NAME",
                    help="extra HMP pmemsave window (repeatable; needs --dump-klog)")
    ap.add_argument("--loader", action="store_true",
                    help="map the CP loader windows 0xFE000000/0xFE800000 (5 MiB each)")
    ap.add_argument("--loader-exec", action="store_true",
                    help="AArch64 loader stage: cp-loader=on,cp-loader-exec=on, cortex-a53 "
                         "cores reset at 0xFE049000 (--cores 1..4; the loader releases "
                         "cores 2..4 itself)")
    ap.add_argument("--pcie-ep-respond", action="store_true",
                    help="declare the AP handshake stand-in: PA 0x00107F00 answers JUMP "
                         "while it holds STBY (passes cp-pcie-ep=respond; needs --loader-exec)")
    ap.add_argument("--cp-timer-irq", action="store_true",
                    help="pass cp-timer-irq=on: PBL timer channels 0..3 raise their "
                         "compare-match IRQ on GIC INTIDs 413..416 instead of plain "
                         "storage with no compare event (default off)")
    ap.add_argument("--cp-dma-window", action="store_true",
                    help="pass cp-dma-window=on: map the two PL330/DMA330 controller "
                         "pages 0xF1056000/0xF1057000 as plain storage, reset 0 = idle, "
                         "no command execution and no completion IRQ (default off)")
    ap.add_argument("--cp-aif-window", action="store_true",
                    help="pass cp-aif-window=on: map the AIF/AIC port register page "
                         "0xF3411000 (4 KiB, port rows 6/16/30/32) as plain storage, "
                         "reset 0, no status bit, clock gate or transfer; the other "
                         "port pages stay unmapped (default off)")
    ap.add_argument("--preload", action="append", default=[], metavar="ADDR=PATH",
                    help="load a file into guest RAM before reset (repeatable)")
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
