"""Single runner for the ILCE-6700 QEMU machine (sony-a6700).

Observer-free by construction: fresh qcow2 overlay on the raw eMMC image, no
gdbstub, no monitor (an HMP unix socket exists only for --snapshot-at /
--load-snapshot).  Command shape: artifacts/a6700-boot/analysis/hwtimer-irq-model.md
section 4.  Hard wall timeout; only this runner's own process group is killed.

  python -m tools.research.a6700_run <rundir> [--machine-opts gpe-execute=on,hwtimer-irq=on]
      [--timeout 200] [--unimp] [--snapshot-at SECONDS | --load-snapshot TAG] [--keep-big-logs]
      [--stall-kill]

--snapshot-at saves HMP `savevm t<SECONDS>` into the run's qcow2 once the UART shows
the guest clock past SECONDS (skips the ~13 s boot later).  --load-snapshot TAG
resumes from that snapshot: <rundir> must already hold the emmc.qcow2 written by
the --snapshot-at run, and the same --machine-opts must be given.

A gate watchdog (tools/research/a6700_gates.py) tails uart0.log and run.out while
QEMU runs, writes gates.json on progress and puts gate_reached/stall_verdict into
summary.txt.  --stall-kill ends the run as soon as a gate misses its deadline
(guest seconds) instead of waiting for --timeout.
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
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Iterable, Iterator

from project_paths import PROJECT_ROOT, host_config
from tools.research.a6700_gates import GateWatch

BOOT = PROJECT_ROOT / "artifacts" / "a6700-boot"


def _qemu_binary() -> Path:
    """QBIN override, else the pinned host build root, else the historical default.

    The host config (``artifacts/.host-state/<platform>/hostconfig.json``) lets a Windows/WSL
    checkout point at its own patched build without editing this file; the literal
    default keeps an unconfigured clone working exactly as before.
    """
    override = os.environ.get("QBIN")
    if override:
        return Path(override)
    literal = Path(os.path.expanduser("~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64"))
    build = host_config().get("qemu_build")
    if build:
        candidate = Path(build) / "qemu-10.0.0" / "build" / "qemu-system-aarch64"
        if candidate.is_file():
            return candidate
    return literal


QBIN = _qemu_binary()
EMMC_BASE = Path(os.environ.get(
    "A6700_EMMC", str(BOOT / "emmc-full.img")))
KERNEL = BOOT / "vmlinux.bin"
DTB = BOOT / "cxd90057.dtb"
INITRD = BOOT / "initrd.img"
BACKUP = Path(os.environ.get(
    "A6700_BACKUP", str(BOOT / "run" / "fat" / "Backup.bin")))
AVCAM = BOOT / "av-cam.bin"
KEMCO = BOOT / "kemco.txt"
DEFAULT_OPTS = "gpe-execute=on,hwtimer-irq=on"
BIG_LOG_BYTES = 50 * 1024 * 1024
UART_TS = re.compile(r"^\[\s*(\d+\.\d+)\]")
# The prefix itself may contain dashes (a6700-pcie-ep, a6700-crypt-window); a
# name-only class silently dropped every multi-dash prefix from the counters.
DEV_PREFIX = re.compile(r"\b(a6700-[A-Za-z0-9_-]+):")
GIC_PATTERNS = ("intid54", "dist write off=104 val=40")


def make_overlay_cmd(base: Path, overlay: Path) -> list[str]:
    return ["qemu-img", "create", "-q", "-f", "qcow2", "-b", str(base), "-F", "raw", str(overlay)]


def build_qemu_cmd(rundir: Path, drive: Path, opts: str, unimp: bool, hmp: bool,
                   load_tag: str | None = None,
                   cp_link: str | None = None) -> list[str]:
    if Path(drive).resolve() == EMMC_BASE.resolve() or Path(drive).suffix != ".qcow2":
        raise ValueError(f"refusing to boot the raw base image or a non-overlay drive: {drive}")
    machine = f"sony-a6700,{opts}"
    chardev: list[str] = []
    if cp_link:
        if "cp-link=" in opts:
            raise ValueError("--cp-link adds cp-link=chl; do not pass cp-link in --machine-opts")
        machine += ",cp-link=chl"
        chardev = ["-chardev",
                   f"socket,id=chl,path={cp_link},server=on,wait=off,telnet=off"]
    cmd = [str(QBIN), "-M", machine, "-smp", "4", "-m", "4G", "-display", "none",
           "-no-reboot", "-serial", f"file:{rundir}/uart0.log",
           "-monitor", f"unix:{rundir}/hmp.sock,server,nowait" if hmp else "none",
           "-kernel", str(KERNEL), "-dtb", str(DTB),
           "-device", f"loader,file={rundir}/kemco.emu.txt,addr=0x400001000,force-raw=on",
           "-device", f"loader,file={INITRD},addr=0x408000000,force-raw=on",
           "-drive", f"if=sd,format=qcow2,file={drive}",
           "-device", f"loader,file={BACKUP},addr=0x404000000,force-raw=on",
           "-device", f"loader,file={AVCAM},addr=0x401000000,force-raw=on"] + chardev
    # icount forces single-threaded TCG ("No MTTCG when icount is enabled").
    # A6700_MTTCG=1 is an opt-in speed experiment without the deterministic clock.
    if os.environ.get("A6700_MTTCG") == "1":
        cmd += ["-accel", "tcg,thread=multi"]
    else:
        cmd += ["-icount", "shift=1,sleep=off"]
    if unimp:
        cmd += ["-d", "unimp,guest_errors", "-D", f"{rundir}/unimp.log"]
    if load_tag:
        cmd += ["-loadvm", load_tag]
    return cmd


def last_uart(path: Path) -> tuple[str | None, float | None]:
    """Last non-empty UART line and its guest timestamp (None if untimestamped)."""
    if not path.exists():
        return None, None
    last = None
    for line in path.read_text(errors="replace").splitlines():
        if line.strip():
            last = line
    m = UART_TS.match(last) if last else None
    return last, float(m.group(1)) if m else None


def uart_guest_time(path: Path) -> float | None:
    """Newest timestamp in the last 64 KiB of the UART log."""
    if not path.exists():
        return None
    with open(path, "rb") as f:
        f.seek(0, 2)
        f.seek(max(0, f.tell() - 65536))
        tail = f.read().decode(errors="replace")
    stamps = [float(m.group(1)) for line in tail.splitlines() if (m := UART_TS.match(line))]
    return stamps[-1] if stamps else None


def count_logs(files: list[Path]) -> dict:
    return scan_logs(_log_lines(files))


def _log_lines(files: Iterable[Path]) -> Iterator[str]:
    for f in files:
        if not f.exists():
            continue
        with open(f, errors="replace") as fh:
            yield from fh


def scan_logs(lines: Iterable[str]) -> dict:
    """Pure one-pass counter over log lines (device prefixes and GIC patterns)."""
    prefixes: Counter = Counter()
    gic = {p: 0 for p in GIC_PATTERNS}
    for line in lines:
        prefixes.update(DEV_PREFIX.findall(line))
        for p in GIC_PATTERNS:
            gic[p] += p in line
    return {"device_prefixes": dict(sorted(prefixes.items())), "gic": gic}


class LineTail:
    """Incremental line reader for an append-only file that may be unlinked.

    QEMU writes uart0.log and run.out while it runs; run.out is deleted at the
    end of the run unless --keep-big-logs.  A missing file simply yields no
    lines, and a shrinking file (recreated) restarts from zero.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.offset = 0
        self.buf = ""

    def poll(self) -> list[str]:
        try:
            with open(self.path, "rb") as f:
                f.seek(0, 2)
                size = f.tell()
                if size < self.offset:  # truncated or replaced by a fresh file
                    self.offset, self.buf = 0, ""
                f.seek(self.offset)
                data = f.read()
                self.offset = f.tell()
        except OSError:  # not created yet, or unlinked at the end of the run
            return []
        lines = (self.buf + data.decode(errors="replace")).split("\n")
        self.buf = lines.pop()  # keep the unterminated remainder for the next poll
        return lines


def write_gates_json(rundir: Path, watch: GateWatch) -> dict:
    """Atomically rewrite gates.json with the current watchdog snapshot."""
    payload = watch.to_dict()
    tmp = rundir / "gates.json.tmp"
    tmp.write_text(json.dumps(payload, indent=2) + "\n")
    os.replace(tmp, rundir / "gates.json")
    return payload


def gate_watcher(rundir: Path, proc: subprocess.Popen, watch: GateWatch, result: dict,
                 t0: float, stall_kill: bool = False) -> None:
    """Feed uart0.log/run.out into the watch and rewrite gates.json on progress."""
    # Run both streams through watch.feed(source, line): bound methods do not
    # compare by identity, so the stream is named here instead.
    tails = ((LineTail(rundir / "uart0.log"), "uart"),
             (LineTail(rundir / "run.out"), "model"))
    # run.out is deleted unless --keep-big-logs; the model lines are the only
    # per-run receipts for the machine's fail-closed decisions, so keep them.
    model_log = rundir / "model.log"
    reached: set[str] = set()
    last_state = "running"
    while proc.poll() is None:
        for tail, source in tails:
            for line in tail.poll():
                watch.feed(source, line)
                if source == "model" and line.startswith("a6700-"):
                    with open(model_log, "a", encoding="utf-8") as fh:
                        fh.write(line if line.endswith("\n") else line + "\n")
        current = set(watch.reached())
        state, gate, reason = watch.verdict(watch.guest_time)
        if current != reached or state != last_state:
            reached, last_state = current, state
            result["gates"] = write_gates_json(rundir, watch)
        result["verdict"] = [state, gate, reason]
        if state == "stalled" and stall_kill:
            result["stalled_after_wall_s"] = round(time.time() - t0, 1)
            try:
                os.killpg(proc.pid, signal.SIGKILL)  # own child's group only
                result["stall_killed"] = True
            except ProcessLookupError:
                pass
            return
        time.sleep(0.5)


def delete_big_logs(rundir: Path, keep: bool) -> dict[str, int]:
    """Delete unimp.log and any *.log/*.out above 50 MB; return deleted name -> bytes."""
    deleted: dict[str, int] = {}
    if keep:
        return deleted
    for f in sorted(rundir.iterdir()):
        if f.is_file() and f.suffix in (".log", ".out") and (
                f.name == "unimp.log" or f.stat().st_size > BIG_LOG_BYTES):
            deleted[f.name] = f.stat().st_size
            f.unlink()
    return deleted


def write_summary(rundir: Path, info: dict, keep_big: bool) -> dict:
    uart_line, uart_ts = last_uart(rundir / "uart0.log")
    summary = dict(info, last_uart_line=uart_line, last_uart_guest_time=uart_ts,
                   **count_logs([rundir / "run.out", rundir / "unimp.log"]))
    summary["deleted_logs"] = delete_big_logs(rundir, keep_big)
    (rundir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    lines = [f"{k}: {v}" for k, v in summary.items() if not isinstance(v, (dict, list))]
    lines += [f"command: {' '.join(summary['command'])}"]
    lines += [f"{k}: {json.dumps(summary[k])}" for k in ("device_prefixes", "gic", "deleted_logs")]
    gates = summary.get("gates") or {}
    if gates:
        lines.append(f"gate_reached: {gates.get('gate_reached') or 'none'}")
        verdict = gates.get("verdict") or {}
        if verdict.get("state") == "stalled":
            lines.append("stall_verdict: "
                         f"('stalled', {verdict.get('gate')!r}, {verdict.get('reason')!r})")
        else:
            lines.append("stall_verdict: running")
    (rundir / "summary.txt").write_text("\n".join(lines) + "\n")
    return summary


def hmp_command(sock_path: Path, command: str, wait: float = 120.0) -> str:
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(wait)
    s.connect(str(sock_path))
    s.recv(65536)  # banner
    s.sendall((command + "\n").encode())
    out = b""
    while not out.rstrip().endswith(b"(qemu)"):
        d = s.recv(65536)
        if not d:
            break
        out += d
    s.close()
    return out.decode(errors="replace")


def snapshot_watcher(rundir: Path, at: float, tag: str, proc: subprocess.Popen, result: dict) -> None:
    while proc.poll() is None:
        t = uart_guest_time(rundir / "uart0.log")
        if t is not None and t >= at and (rundir / "hmp.sock").exists():
            try:
                result["output"] = hmp_command(rundir / "hmp.sock", f"savevm {tag}")
                result["saved_at_guest_time"] = t
            except OSError as e:
                result["error"] = str(e)
            return
        time.sleep(0.5)


def run(args: argparse.Namespace) -> dict:
    rundir = Path(args.rundir).resolve()
    overlay = rundir / "emmc.qcow2"
    if args.load_snapshot:
        if not overlay.exists():
            raise SystemExit(f"--load-snapshot needs {overlay} from a --snapshot-at run")
    else:
        if overlay.exists():
            raise SystemExit(f"{overlay} exists; refusing to reuse a run directory")
        rundir.mkdir(parents=True, exist_ok=True)
        subprocess.run(make_overlay_cmd(EMMC_BASE, overlay), check=True)
    (rundir / "kemco.emu.txt").write_text(KEMCO.read_text().replace(
        "console=ttynull0", "console=ttyAMA0,460800 earlycon=pl011,0xf1000000"))
    for stale in ("uart0.log", "run.out", "unimp.log", "hmp.sock",
                  "gates.json", "gates.json.tmp"):
        (rundir / stale).unlink(missing_ok=True)
    if args.cp_link:
        Path(args.cp_link).unlink(missing_ok=True)
    tag = f"t{int(args.snapshot_at)}" if args.snapshot_at is not None else None
    cmd = build_qemu_cmd(rundir, overlay, args.machine_opts, args.unimp,
                         hmp=tag is not None or bool(args.load_snapshot),
                         load_tag=args.load_snapshot, cp_link=args.cp_link)
    qsha = hashlib.sha256(QBIN.read_bytes()).hexdigest()
    t0 = time.time()
    snap: dict = {}
    gate_state: dict = {}
    watch = GateWatch()
    with open(rundir / "run.out", "w") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        if tag:
            threading.Thread(target=snapshot_watcher, daemon=True,
                             args=(rundir, args.snapshot_at, tag, proc, snap)).start()
        gates_thread = threading.Thread(target=gate_watcher, daemon=True,
                                        args=(rundir, proc, watch, gate_state, t0,
                                              args.stall_kill))
        gates_thread.start()
        try:
            status = f"exit {proc.wait(timeout=args.timeout)}"
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)  # own child's group only
            proc.wait()
            status = f"timeout after {args.timeout} s (killed)"
        wall = round(time.time() - t0, 1)
        gates_thread.join(timeout=2)
    if gate_state.get("stall_killed"):
        gate = (gate_state.get("verdict") or [None, None])[1]
        status = (f"stall-kill at {gate_state['stalled_after_wall_s']} s wall "
                  f"(gate {gate}, guest {watch.guest_time})")
    info = {"qemu_binary": str(QBIN), "qemu_sha256": qsha, "command": cmd, "exit_status": status,
            "wall_seconds": wall, "gates": write_gates_json(rundir, watch)}
    if snap or tag:
        info["snapshot"] = dict(snap, tag=tag)
    if "stalled_after_wall_s" in gate_state:
        info["stalled_after_wall_s"] = gate_state["stalled_after_wall_s"]
    return write_summary(rundir, info, args.keep_big_logs)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("rundir")
    ap.add_argument("--machine-opts", default=DEFAULT_OPTS)
    ap.add_argument("--timeout", type=float, default=200)
    ap.add_argument("--unimp", action="store_true", help="enable -d unimp,guest_errors log")
    ap.add_argument("--cp-link", metavar="SOCKET",
                    help="typed CP link peer: adds -chardev socket,id=chl,path=SOCKET "
                         "(server) and cp-link=chl to --machine-opts; the fake peer "
                         "is artifacts/a6700-boot/analysis/a6700-link/peer.py")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--snapshot-at", type=float, metavar="GUEST_SECONDS")
    g.add_argument("--load-snapshot", metavar="TAG")
    ap.add_argument("--keep-big-logs", action="store_true")
    ap.add_argument("--stall-kill", action="store_true",
                    help="kill QEMU when a gate misses its guest-time deadline")
    s = run(ap.parse_args(argv))
    print(f"{s['exit_status']}; last UART t={s['last_uart_guest_time']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
