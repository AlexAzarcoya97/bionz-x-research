"""Cross-platform launcher for the shared headless GhidraMCP server.

  python -m tools.research.ghidra_mcp env
  python -m tools.research.ghidra_mcp command --project ~/ghidra-projects/a6700-headless.gpr
  python -m tools.research.ghidra_mcp start  --project ~/ghidra-projects/a6700-headless.gpr
  python -m tools.research.ghidra_mcp status --port 8089
  python -m tools.research.ghidra_mcp stop   --port 8089

It replaces the former host-specific ``artifacts/tools/ghidra-mcp/run-headless*.sh``
scripts: the Ghidra home, Java, jar and project paths come from
:func:`project_paths.host_config`, and the pid/log files are written to the
non-synced host state directory so a machine hand-off never carries a stale pid.
Only ``start``/``stop`` mutate anything; ``env`` and ``command`` are read-only.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from project_paths import PROJECT_ROOT, host_config, host_state_dir
from tools.research.host_check import port_is_free

DEFAULT_PORT = 8089
DEFAULT_BIND = "127.0.0.1"
DEFAULT_HEAP = "4g"
DEFAULT_PROJECT = "a6700-headless.gpr"
JAR_RELATIVE = Path("artifacts") / "tools" / "ghidra-mcp" / "src" / "target" / "GhidraMCP-7.1.0.jar"
MAIN_CLASS = "com.xebyte.headless.GhidraMCPHeadlessServer"
_JAVA_ENV = "A6400_GHIDRA_MCP_JAVA"
_JAR_ENV = "A6400_GHIDRA_MCP_JAR"


def _executable(path: str) -> str | None:
    candidate = Path(path)
    if candidate.is_file():
        return str(candidate)
    return shutil.which(path)


def _homebrew_jdks() -> list[str]:
    """macOS Homebrew JDKs ordered newest first (unversioned 'openjdk' first)."""
    found: list[tuple[int, str]] = []
    for prefix in (Path("/opt/homebrew/opt"), Path("/usr/local/opt")):
        if not prefix.is_dir():
            continue
        for directory in prefix.glob("openjdk*"):
            if found_java := _executable(str(directory / "bin" / "java")):
                match = re.search(r"@(\d+)", directory.name)
                found.append((int(match.group(1)) if match else 999, found_java))
    return [path for _, path in sorted(found, key=lambda item: item[0], reverse=True)]


def resolve_java(config: dict, override: str = "") -> str | None:
    """First usable Java launcher.

    An explicit ``override``/``A6400_GHIDRA_MCP_JAVA`` always wins. On macOS the
    Homebrew JDKs (newest first) come before ``JAVA_HOME``/``PATH`` because the
    Homebrew default ``openjdk@17`` is too old for Ghidra 12; elsewhere
    ``JAVA_HOME`` wins, matching the pinned REA toolchain.
    """
    for candidate in (override, os.environ.get(_JAVA_ENV, "")):
        if candidate and (found := _executable(candidate)):
            return found
    java_home = Path(os.environ["JAVA_HOME"]) / "bin" / ("java.exe" if os.name == "nt" else "java") \
        if os.environ.get("JAVA_HOME") else None
    ordered: list[str | None] = []
    if config.get("platform") == "macos":
        ordered += _homebrew_jdks()
        ordered.append(str(java_home) if java_home else None)
    else:
        ordered.append(str(java_home) if java_home else None)
        ordered.append(os.environ.get("JAVA", ""))
    ordered.append(shutil.which("java"))
    for candidate in ordered:
        if candidate and (found := _executable(candidate)):
            return found
    return _executable("java")


def resolve_jar(override: str = "") -> Path:
    for candidate in (override, os.environ.get(_JAR_ENV, "")):
        if candidate:
            return Path(candidate).expanduser()
    return PROJECT_ROOT / JAR_RELATIVE


def resolve_project(config: dict, project: str = "") -> Path:
    if project:
        return Path(project).expanduser()
    root = config.get("ghidra_projects") or str(Path.home() / "ghidra-projects")
    return Path(root).expanduser() / DEFAULT_PROJECT


def classpath(ghidra_home: Path, jar: Path) -> str:
    """Ghidra runtime jars + the GhidraMCP jar, joined with the host separator."""
    entries = [str(jar)]
    for sub in ("Framework", "Features", "Processors"):
        for directory in sorted((ghidra_home / "Ghidra" / sub).glob("*/lib")):
            entries.extend(str(lib) for lib in sorted(directory.glob("*.jar")))
    return os.pathsep.join(entries)


def build_command(config: dict, *, java: str, jar: Path, project: Path, program: str = "",
                  port: int = DEFAULT_PORT, bind: str = DEFAULT_BIND,
                  heap: str = DEFAULT_HEAP) -> list[str]:
    """Full java argv for the headless server (no existence checks; see start)."""
    ghidra_home = Path(config["ghidra_home"]).expanduser()
    command = [
        java, f"-Xmx{heap}", "-XX:+UseG1GC",
        f"-Dghidra.home={ghidra_home}",
        "-Dapplication.name=GhidraMCP",
        "-classpath", classpath(ghidra_home, jar),
        MAIN_CLASS, "--bind", bind, "--port", str(port),
        "--project", str(project),
    ]
    if program:
        command += ["--program", program]
    return command


def state_files(port: int) -> tuple[Path, Path]:
    directory = host_state_dir(PROJECT_ROOT)
    return directory / f"ghidra-mcp-{port}.pid", directory / f"ghidra-mcp-{port}.log"


def read_pid(port: int) -> int | None:
    pid_file, _ = state_files(port)
    try:
        return int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def process_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def start(args) -> int:
    config = host_config()
    if not config.get("ghidra_home"):
        print("error: GHIDRA_HOME / host_config ghidra_home is unset; run scripts/bootstrap",
              file=sys.stderr)
        return 2
    ghidra_home = Path(config["ghidra_home"]).expanduser()
    if not ghidra_home.is_dir():
        print(f"error: Ghidra home not found: {ghidra_home}", file=sys.stderr)
        return 2
    jar = resolve_jar(args.jar)
    if not jar.is_file():
        print(f"error: GhidraMCP jar not found: {jar}", file=sys.stderr)
        return 2
    java = resolve_java(config, args.java)
    if not java:
        print("error: no Java found; set JAVA_HOME or A6400_GHIDRA_MCP_JAVA", file=sys.stderr)
        return 2
    project = resolve_project(config, args.project)
    if not project.exists():
        print(f"error: Ghidra project not found: {project}", file=sys.stderr)
        return 2
    if read_pid(args.port) and process_alive(read_pid(args.port)):
        print(f"error: a server for port {args.port} is already running (pid {read_pid(args.port)})",
              file=sys.stderr)
        return 2

    pid_file, log_file = state_files(args.port)
    command = build_command(config, java=java, jar=jar, project=project,
                            program=args.program, port=args.port, bind=args.bind, heap=args.heap)
    kwargs = {"stdout": log_file.open("a", encoding="utf-8"), "stderr": subprocess.STDOUT,
              "stdin": subprocess.DEVNULL, "cwd": str(PROJECT_ROOT)}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    else:
        kwargs["start_new_session"] = True
    process = subprocess.Popen(command, **kwargs)
    pid_file.write_text(f"{process.pid}\n", encoding="utf-8")
    print(f"started pid {process.pid} on {args.bind}:{args.port}")
    print(f"log  {log_file}")
    return 0


def stop(args) -> int:
    pid = read_pid(args.port)
    if not pid or not process_alive(pid):
        print(f"no running server registered for port {args.port}")
        return 0
    try:
        os.kill(pid, 15)
    except OSError as error:
        print(f"error: could not signal pid {pid}: {error}", file=sys.stderr)
        return 2
    print(f"signalled pid {pid}")
    return 0


def status(args) -> int:
    pid = read_pid(args.port)
    alive = bool(pid and process_alive(pid))
    free = port_is_free(args.port)
    _, log_file = state_files(args.port)
    print(f"pid       {pid if alive else 'none'}")
    print(f"port      {args.port} {'free' if free else 'in use'}")
    print(f"log       {log_file}")
    return 0 if (alive or free) else 1


def env_report(args) -> int:
    config = host_config()
    jar = resolve_jar(args.jar)
    java = resolve_java(config, args.java) or ""
    project = resolve_project(config, args.project)
    report = {
        "platform": config["platform"],
        "ghidra_home": config["ghidra_home"] or None,
        "ghidra_home_exists": bool(config["ghidra_home"]) and Path(config["ghidra_home"]).is_dir(),
        "java": java or None,
        "jar": str(jar),
        "jar_exists": jar.is_file(),
        "project": str(project),
        "project_exists": project.exists(),
        "state_dir": config["state_dir"],
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for key, value in report.items():
            print(f"{key:<18} {value}")
    return 0


def command_report(args) -> int:
    config = host_config()
    command = build_command(config, java=resolve_java(config, args.java) or "java",
                            jar=resolve_jar(args.jar), project=resolve_project(config, args.project),
                            program=args.program, port=args.port, bind=args.bind, heap=args.heap)
    if args.json:
        print(json.dumps(command, indent=2))
    else:
        print(" ".join(command))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="action", required=True)
    for name, handler in (("env", env_report), ("command", command_report),
                          ("start", start), ("stop", stop), ("status", status)):
        child = sub.add_parser(name)
        child.add_argument("--port", type=int, default=DEFAULT_PORT)
        child.add_argument("--project", default="")
        child.add_argument("--program", default="")
        child.add_argument("--java", default="")
        child.add_argument("--jar", default="")
        if name in ("start", "command"):
            child.add_argument("--bind", default=DEFAULT_BIND)
            child.add_argument("--heap", default=DEFAULT_HEAP)
        if name in ("env", "command"):
            child.add_argument("--json", action="store_true")
        child.set_defaults(func=handler)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
