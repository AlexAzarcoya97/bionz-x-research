#!/usr/bin/env python3
"""PreToolUse hook that converts .ppm/.pnm/.pgm/.pbm reads to PNG in memory.

Prevents Antigravity sessions from returning `image/x-portable-pixmap` in
`contents.function_response.inline_data`, which triggers HTTP 400
INVALID_ARGUMENT and terminates the session.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

PNM_SUFFIXES = frozenset({".ppm", ".pgm", ".pbm", ".pnm"})
PATH_KEYS = ("Path", "AbsolutePath", "path", "file_path")
FALLBACK_PILLOW_PYTHON = Path("/usr/bin/python3")


def _encode_png(width: int, height: int, color_type: int, pixels: bytes) -> bytes:
    """Encode raw 8-bit RGB (color_type=2) or Grayscale (color_type=0) pixels as PNG."""
    channels = 3 if color_type == 2 else 1
    stride = width * channels
    if len(pixels) != stride * height:
        raise ValueError(
            f"Pixel payload length {len(pixels)} != expected {stride * height}"
        )

    def chunk(kind: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(kind + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", crc)

    scanlines = b"".join(
        b"\x00" + pixels[i : i + stride] for i in range(0, len(pixels), stride)
    )
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(scanlines))
        + chunk(b"IEND", b"")
    )


def _parse_pnm_header(raw: bytes) -> tuple[bytes, int, int, int, bytes]:
    """Parse binary Netpbm (P5/P6) header with optional # comments."""
    tokens: list[bytes] = []
    pos = 0
    n = len(raw)
    while len(tokens) < 4:
        while pos < n and raw[pos] in b" \t\r\n":
            pos += 1
        if pos >= n:
            raise ValueError("Truncated PNM header")
        if raw[pos] == ord("#"):
            nl = raw.find(b"\n", pos)
            pos = n if nl < 0 else nl + 1
            continue
        start = pos
        while pos < n and raw[pos] not in b" \t\r\n#":
            pos += 1
        tokens.append(raw[start:pos])
    magic = tokens[0]
    width, height, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if width <= 0 or height <= 0 or maxval <= 0:
        raise ValueError(f"Invalid PNM dimensions/maxval: {width}x{height} max={maxval}")
    if pos >= n or raw[pos] not in b" \t\r\n":
        raise ValueError("Missing whitespace after PNM maxval")
    return magic, width, height, maxval, raw[pos + 1 :]


def ppm_to_png_bytes(path: Path) -> bytes:
    """Convert a Netpbm (.ppm/.pgm/.pbm/.pnm) file to PNG bytes in memory."""
    try:
        from PIL import Image

        with Image.open(path) as img:
            buf = io.BytesIO()
            img.convert("RGB").save(buf, format="PNG")
            return buf.getvalue()
    except ImportError:
        pass

    raw = path.read_bytes()
    try:
        magic, width, height, maxval, pixels = _parse_pnm_header(raw)
    except ValueError:
        magic = raw[:2]
        width = height = maxval = 0
        pixels = b""

    if magic == b"P6" and maxval == 255:
        return _encode_png(width, height, 2, pixels)
    if magic == b"P5" and maxval == 255:
        return _encode_png(width, height, 0, pixels)

    if FALLBACK_PILLOW_PYTHON.is_file():
        res = subprocess.run(
            [
                str(FALLBACK_PILLOW_PYTHON),
                "-c",
                (
                    "import io, sys; from PIL import Image; "
                    "buf = io.BytesIO(); "
                    "Image.open(sys.argv[1]).convert('RGB').save(buf, format='PNG'); "
                    "sys.stdout.buffer.write(buf.getvalue())"
                ),
                str(path),
            ],
            capture_output=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.startswith(b"\x89PNG\r\n\x1a\n"):
            return res.stdout
        err = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Fallback Pillow conversion failed: {err or res.returncode}")

    raise RuntimeError(
        f"Pillow is not installed in {sys.executable} and PNM format {magic!r} "
        f"(maxval={maxval}) is not supported by the stdlib fallback"
    )


def _write_cached_png(src: Path) -> Path:
    """Convert src to PNG in memory and atomically cache it in the system temp dir."""
    src_bytes = src.read_bytes()
    digest = hashlib.sha256(src_bytes).hexdigest()
    cache_dir = Path(tempfile.gettempdir()) / "agy-ppm-png"
    cache_dir.mkdir(parents=True, exist_ok=True)
    png_path = cache_dir / f"{digest[:16]}-{src.stem}.png"
    if png_path.is_file():
        return png_path

    png_bytes = ppm_to_png_bytes(src)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".png", dir=str(cache_dir))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(png_bytes)
        os.replace(tmp_name, png_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return png_path


def evaluate_hook(payload: dict) -> dict:
    """Evaluate a PreToolUse hook payload and return the hook decision dict."""
    tool_call = payload.get("toolCall")
    args = tool_call.get("args") if isinstance(tool_call, dict) else None
    if not isinstance(args, dict):
        return {"decision": "allow"}

    matched_key = None
    raw_path = None
    for key in PATH_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val:
            matched_key = key
            raw_path = val
            break

    if matched_key is None or raw_path is None:
        return {"decision": "allow"}

    src = Path(raw_path)
    if src.suffix.lower() not in PNM_SUFFIXES:
        return {"decision": "allow"}

    if not src.is_absolute():
        cwd = payload.get("cwd")
        if isinstance(cwd, str) and cwd:
            src = Path(cwd) / src

    try:
        png_path = _write_cached_png(src)
    except Exception as exc:
        return {
            "decision": "deny",
            "reason": (
                f"Blocked reading {src} directly: MIME image/x-portable-pixmap "
                "causes HTTP 400 and kills the session. Convert to PNG with Pillow "
                f"first and read the PNG instead. ({exc})"
            ),
        }

    return {
        "decision": "allow",
        "overwrite": {matched_key: str(png_path)},
    }


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except Exception as exc:
        print(
            json.dumps(
                {
                    "decision": "deny",
                    "reason": f"ppm_guard.py failed to parse hook payload: {exc}",
                }
            )
        )
        return 0

    if not isinstance(payload, dict):
        payload = {}
    print(json.dumps(evaluate_hook(payload)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
