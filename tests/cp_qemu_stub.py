"""Platform-neutral stand-in for the QEMU binary in the CP runner tests.

``a6700_cp_run.run`` only needs a child process that exits; it writes
``summary.json`` itself.  A POSIX shell script cannot be started by
``CreateProcess`` on Windows, so Windows gets a batch file instead (Python
documents that ``CreateProcess`` launches ``.bat``/``.cmd`` files through the
system shell).
"""
from __future__ import annotations

import os
from pathlib import Path


def write_qemu_stub(directory: Path) -> Path:
    """Write a no-op executable into *directory* and return its path."""
    if os.name == "nt":
        stub = directory / "qemu-stub.cmd"
        stub.write_text("@echo off\r\nexit /b 0\r\n", encoding="ascii")
    else:
        stub = directory / "qemu-stub"
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        stub.chmod(0o755)
    return stub
