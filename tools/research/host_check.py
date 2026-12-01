"""Host environment report for seamless multi-machine work.

  python -m tools.research.host_check
  python -m tools.research.host_check --json
  python -m tools.research.host_check --write-config

Prints how the checkout resolves its per-host paths (interpreter, tool roots,
Ghidra, QEMU build, transient state) and whether heavy processes are running that
would make a machine hand-off unsafe. It starts, stops and modifies nothing except
``--write-config``, which pins the resolved paths to
``artifacts/.host-state/<platform>/hostconfig.json`` for this host only. The file is never
synced (see ``docs/HOST_SWITCHING.md``).
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys

from project_paths import HOST_STATE_REL, PROJECT_ROOT, host_config, host_platform

GHIDRA_TCP_PORT = 8089
_QEMU_RE = re.compile(r"qemu-system-(aarch64|arm)")
_PINNED_KEYS = ("tools_root", "venv", "ghidra_home", "ghidra_projects", "qemu_build")


def path_state(value: str, *, expect_dir: bool = False) -> str:
    """'set' when present, 'missing' when configured but absent, '-' when unset."""
    if not value:
        return "-"
    path = Path(value)
    exists = path.is_dir() if expect_dir else path.exists()
    return "set" if exists else "missing"


def port_is_free(port: int, is_free=None) -> bool:
    """True when nothing is listening on ``port`` (loopback + wildcard binds)."""
    if is_free is not None:
        return is_free(port)
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "0.0.0.0")):
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            sock.bind((host, port))
        except OSError:
            return False
        finally:
            sock.close()
    return True


def running_heavy_processes() -> dict:
    """Read-only snapshot of QEMU and Ghidra host processes (empty off POSIX)."""
    if os.name == "nt" or not sys.platform.startswith(("darwin", "linux")):
        return {"qemu": [], "ghidra": []}
    try:
        out = subprocess.run(["ps", "-axo", "pid=,command="], capture_output=True,
                             text=True, timeout=15, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return {"qemu": [], "ghidra": []}
    qemu, ghidra = [], []
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        pid, command = parts
        if _QEMU_RE.search(command):
            qemu.append(int(pid))
        elif "GhidraMCPHeadlessServer" in command:
            ghidra.append(int(pid))
    return {"qemu": qemu, "ghidra": ghidra}


def write_config(config: dict, destination: Path) -> Path:
    """Persist only the pin-able path keys, keeping the schema version."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema_version": config["schema_version"]}
    payload.update({key: config.get(key, "") for key in _PINNED_KEYS})
    destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return destination


def collect(root=PROJECT_ROOT) -> dict:
    config = host_config(root)
    processes = running_heavy_processes()
    return {
        "config": config,
        "paths": {
            "repo_python": path_state(config["repo_python"]),
            "tools_root": path_state(config["tools_root"], expect_dir=True),
            "ghidra_home": path_state(config["ghidra_home"], expect_dir=True),
            "ghidra_projects": path_state(config["ghidra_projects"], expect_dir=True),
            "qemu_build": path_state(config["qemu_build"], expect_dir=True),
        },
        "processes": processes,
        "ghidra_port_free": port_is_free(GHIDRA_TCP_PORT),
    }


def sync_safe(report: dict) -> bool:
    """A hand-off is safe when no QEMU/Ghidra process is writing into the tree."""
    return not report["processes"]["qemu"] and not report["processes"]["ghidra"]


def format_report(report: dict) -> str:
    config = report["config"]
    lines = [
        f"host        {config['platform']} / {config['arch']}",
        f"repo        {config['repo_root']}",
        f"interpreter {config['repo_python']}  [{report['paths']['repo_python']}]",
        f"state dir   {Path(config['state_dir']).relative_to(PROJECT_ROOT).as_posix()}",
    ]
    for key in ("tools_root", "ghidra_home", "ghidra_projects", "qemu_build"):
        value = config.get(key) or "(unset)"
        lines.append(f"{key:<11} {value}  [{report['paths'][key]}]")
    procs = report["processes"]
    lines.append(f"qemu procs  {procs['qemu'] or 'none'}")
    lines.append(f"ghidra      {procs['ghidra'] or 'none'}")
    lines.append(f"port {GHIDRA_TCP_PORT}  {'free' if report['ghidra_port_free'] else 'in use'}")
    lines.append(f"hand-off    {'SAFE' if sync_safe(report) else 'wait: stop QEMU/Ghidra first'}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--write-config", action="store_true",
                        help="pin resolved paths to the host config file")
    args = parser.parse_args(argv)

    report = collect()
    if args.write_config:
        destination = write_config(report["config"], report["config"]["config_path"])
        print(f"wrote {destination}")
        return 0
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(format_report(report))
    print(f"\nhost state: {HOST_STATE_REL.as_posix()}/ (never synced)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
