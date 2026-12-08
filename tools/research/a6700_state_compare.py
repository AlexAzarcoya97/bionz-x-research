"""Compare an ILCE-6700 live ``--state`` snapshot with text captured from an emulator boot.

Offline only: it reads text files and writes a Markdown report. The live side is the
``state/`` directory written by ``a6700_jiritsu_dump --state`` on your own camera; the
emulator side is plain ``/proc`` text you captured from your own ``sony-a6700`` run (for
example ``cat /proc/interrupts`` on the serial console). Neither input is shipped with
the repository, and the report can carry device data, so write it below ``artifacts/``.

The comparison is a work list, not a verdict: an interrupt that fires on the camera and is
absent or silent in the emulator is a lead for a missing or idle device model. Snapshots
taken in different states (boot stage, screen, attached devices) differ for that reason alone.
"""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
import re
import sys

IRQ_LINE = re.compile(r"^\s*(\d+):((?:\s+\d+)+)\s+(\S+)\s+(\d+)\s+(Level|Edge)\s+(.*\S)\s*$")
STAT_LINE = re.compile(r"^(\d+) \((.*)\) (\S) ")


def parse_interrupts(text: str) -> dict[int, dict]:
    """``/proc/interrupts`` lines with a chip, a hardware number and a trigger; other lines are skipped."""
    rows = {}
    for line in text.splitlines():
        match = IRQ_LINE.match(line)
        if match:
            counts = [int(value) for value in match.group(2).split()]
            rows[int(match.group(1))] = {
                "total": sum(counts), "cpus": [i for i, value in enumerate(counts) if value],
                "chip": match.group(3), "hwirq": int(match.group(4)),
                "trigger": match.group(5), "name": match.group(6)}
    return rows


def parse_modules(text: str) -> list[str]:
    """Module names from ``/proc/modules`` (lines that carry the ``Live`` state column)."""
    return [line.split()[0] for line in text.splitlines()
            if re.match(r"^\w+ \d+ \d+ \S+ Live ", line)]


def parse_mounts(text: str) -> list[tuple[str, str, str]]:
    """``(device, mount point, type)`` from ``/proc/mounts`` lines."""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 6 and parts[1].startswith("/") and parts[4].isdigit() and parts[5].isdigit():
            rows.append((parts[0], parts[1], parts[2]))
    return rows


def parse_task_names(text: str) -> list[str]:
    """Thread names from ``/proc/<pid>/task/*/stat`` lines."""
    return [m.group(2) for m in map(STAT_LINE.match, text.splitlines()) if m]


def interrupt_rows(live_a: dict, live_b: dict | None, gap_s: float | None, sim: dict | None) -> list[dict]:
    """One row per interrupt of either side with a status that names the difference."""
    rows = []
    for irq in sorted(set(live_a) | set(sim or {})):
        live, emu = live_a.get(irq), (sim or {}).get(irq)
        row = {"irq": irq, "live": live, "sim": emu, "rate": None, "notes": []}
        if live and live_b and irq in live_b and gap_s:
            row["rate"] = (live_b[irq]["total"] - live["total"]) / gap_s
        if sim is None:
            row["status"] = "live only (no emulator capture given)"
        elif live is None:
            row["status"] = "emulator only"
        elif emu is None:
            row["status"] = "MISSING in emulator" if live["total"] else "not registered in emulator (idle on camera)"
        else:
            if live["total"] and not emu["total"]:
                row["status"] = "SILENT in emulator"
            elif emu["total"] and not live["total"]:
                row["status"] = "fires only in emulator"
            else:
                row["status"] = "both fire" if live["total"] else "both idle"
            for key in ("trigger", "name"):
                if live[key] != emu[key]:
                    row["notes"].append(f"{key}: camera {live[key]!r}, emulator {emu[key]!r}")
        rows.append(row)
    return rows


def set_diff(live: list[str], sim: list[str] | None) -> dict:
    if sim is None:
        return {"live_only": sorted(set(live)), "sim_only": [], "common": [], "compared": False}
    return {"live_only": sorted(set(live) - set(sim)), "sim_only": sorted(set(sim) - set(live)),
            "common": sorted(set(live) & set(sim)), "compared": True}


def _read(path: Path | None) -> str | None:
    return path.read_text(encoding="utf-8", errors="replace") if path and path.is_file() else None


def sample_gap(state_dir: Path) -> float | None:
    """Seconds between the two interrupt samples, from the sibling ``report.json`` timestamps."""
    report = state_dir.parent / "report.json"
    if not report.is_file():
        return None
    times = {row["name"]: row["t"] for row in json.loads(report.read_text(encoding="utf-8"))
             .get("state", {}).get("queries", []) if "t" in row}
    if "interrupts_1" not in times or "interrupts_2" not in times:
        return None
    first, second = (datetime.datetime.fromisoformat(times[name]) for name in ("interrupts_1", "interrupts_2"))
    return (second - first).total_seconds() or None


def build_report(state_dir: Path, sim_interrupts: str | None, sim_modules: str | None,
                 sim_mounts: str | None, sim_tasks: str | None) -> str:
    live_a = parse_interrupts(_read(state_dir / "interrupts_1.txt") or "")
    second = _read(state_dir / "interrupts_2.txt")
    live_b = parse_interrupts(second) if second else None
    gap = sample_gap(state_dir)
    sim_irqs = parse_interrupts(sim_interrupts) if sim_interrupts is not None else None
    rows = interrupt_rows(live_a, live_b, gap, sim_irqs)
    out = ["# ILCE-6700 live state against an emulator capture", "",
           "Generated by `tools.research.a6700_state_compare`. Inputs are local captures; keep this file untracked.", "",
           "## Interrupts", ""]
    if gap is None:
        out += ["No sample gap found (no `report.json` beside the state directory): rates are not computed.", ""]
    out += ["| IRQ | Trigger | Name (camera) | Camera count | Camera rate /s | Emulator count | Status | Notes |",
            "| ---: | --- | --- | ---: | ---: | ---: | --- | --- |"]
    for row in rows:
        side = row["live"] or row["sim"]
        rate = "" if row["rate"] is None else f"{row['rate']:.1f}"
        out.append(f"| {row['irq']} | {side['trigger']} | {side['name']} | "
                   f"{row['live']['total'] if row['live'] else ''} | {rate} | "
                   f"{row['sim']['total'] if row['sim'] else ''} | {row['status']} | {'; '.join(row['notes'])} |")
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    out += ["", "Summary: " + ", ".join(f"{name}: {count}" for name, count in sorted(counts.items())), ""]

    live_tasks = []
    for path in sorted(state_dir.glob("pid_*_tasks.txt")):
        live_tasks += parse_task_names(path.read_text(encoding="utf-8", errors="replace"))
    sections = (
        ("Kernel modules", parse_modules(_read(state_dir / "modules.txt") or ""),
         parse_modules(sim_modules) if sim_modules is not None else None),
        ("Mounts (device mount-point type)",
         [" ".join(row) for row in parse_mounts(_read(state_dir / "mounts.txt") or "")],
         [" ".join(row) for row in parse_mounts(sim_mounts)] if sim_mounts is not None else None),
        ("Thread names of user processes", live_tasks,
         parse_task_names(sim_tasks) if sim_tasks is not None else None),
    )
    for title, live, sim in sections:
        diff = set_diff(live, sim)
        out += [f"## {title}", ""]
        if not diff["compared"]:
            out += [f"No emulator capture given. Camera: {len(set(live))} distinct entries.", ""]
            continue
        out += [f"Common: {len(diff['common'])}. Camera only: {len(diff['live_only'])}. "
                f"Emulator only: {len(diff['sim_only'])}.", "",
                "- Camera only: " + (", ".join(f"`{name}`" for name in diff["live_only"]) or "none"),
                "- Emulator only: " + (", ".join(f"`{name}`" for name in diff["sim_only"]) or "none"), ""]
    return "\n".join(out)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--live-state", required=True, type=Path,
                        help="state/ directory of an a6700_jiritsu_dump --state run")
    parser.add_argument("--sim-interrupts", type=Path, help="emulator /proc/interrupts text")
    parser.add_argument("--sim-modules", type=Path, help="emulator /proc/modules text")
    parser.add_argument("--sim-mounts", type=Path, help="emulator /proc/mounts text")
    parser.add_argument("--sim-tasks", type=Path, help="emulator /proc/<pid>/task/*/stat text")
    parser.add_argument("--out", type=Path, help="Markdown report path (default: standard output)")
    args = parser.parse_args(argv)
    if not (args.live_state / "interrupts_1.txt").is_file():
        print(f"Refusing: {args.live_state} has no interrupts_1.txt (not a --state directory)", file=sys.stderr)
        return 2
    for name in ("sim_interrupts", "sim_modules", "sim_mounts", "sim_tasks"):
        path = getattr(args, name)
        if path is not None and not path.is_file():
            print(f"Refusing: {path} does not exist", file=sys.stderr)
            return 2
    text = build_report(args.live_state, _read(args.sim_interrupts), _read(args.sim_modules),
                        _read(args.sim_mounts), _read(args.sim_tasks))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
