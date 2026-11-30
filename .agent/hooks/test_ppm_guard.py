"""Unit tests for .agent/hooks/ppm_guard.py under Pillow and stdlib fallback."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HOOK_SCRIPT = Path(__file__).resolve().parent / "ppm_guard.py"
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _interps() -> list[str]:
    candidates = [sys.executable, "/usr/bin/python3", "/opt/homebrew/bin/python3"]
    seen: list[str] = []
    for cand in candidates:
        resolved = shutil.which(cand) or cand
        if Path(resolved).is_file() and resolved not in seen:
            seen.append(resolved)
    return seen


def _run_hook(python_bin: str, payload: dict) -> dict:
    proc = subprocess.run(
        [python_bin, str(HOOK_SCRIPT)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


def _decode_png_with_pillow(png_path: Path) -> tuple[tuple[int, int], tuple[int, ...]]:
    """Decode PNG using whichever Python has Pillow (usually /usr/bin/python3)."""
    py = "/usr/bin/python3" if Path("/usr/bin/python3").is_file() else sys.executable
    code = (
        "import json, sys; from PIL import Image; "
        "im = Image.open(sys.argv[1]).convert('RGB'); "
        "print(json.dumps({'size': list(im.size), 'px0': list(im.getpixel((0, 0)))}))"
    )
    proc = subprocess.run(
        [py, "-c", code, str(png_path)],
        text=True,
        capture_output=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    return tuple(data["size"]), tuple(data["px0"])


class PpmGuardHookTests(unittest.TestCase):
    def test_non_ppm_paths_pass_through_unchanged(self) -> None:
        for py in _interps():
            with self.subTest(python=py):
                for name in ("frame.png", "script.py", "notes.md"):
                    res = _run_hook(
                        py,
                        {"toolCall": {"name": "read_file", "args": {"Path": f"/tmp/{name}"}}},
                    )
                    self.assertEqual(res, {"decision": "allow"})

    def test_valid_p6_ppm_with_comment_and_uppercase_ext_converts_to_png(self) -> None:
        ppm_bytes = b"P6\n# QEMU screendump\n2 2\n255\n" + bytes(
            [255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255]
        )
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "SAMPLE.PPM"
            src.write_bytes(ppm_bytes)
            for py in _interps():
                with self.subTest(python=py):
                    res = _run_hook(
                        py,
                        {"toolCall": {"name": "read_file", "args": {"Path": str(src)}}},
                    )
                    self.assertEqual(res.get("decision"), "allow")
                    out_path = Path(res["overwrite"]["Path"])
                    self.assertTrue(out_path.is_file())
                    self.assertEqual(out_path.suffix, ".png")
                    self.assertTrue(out_path.read_bytes().startswith(PNG_SIG))
                    size, px0 = _decode_png_with_pillow(out_path)
                    self.assertEqual(size, (2, 2))
                    self.assertEqual(px0, (255, 0, 0))

    def test_valid_p5_pgm_converts_to_png(self) -> None:
        pgm_bytes = b"P5\n2 2\n255\n" + bytes([10, 80, 160, 240])
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "gray.pgm"
            src.write_bytes(pgm_bytes)
            for py in _interps():
                with self.subTest(python=py):
                    res = _run_hook(
                        py,
                        {"toolCall": {"name": "view_file", "args": {"AbsolutePath": str(src)}}},
                    )
                    self.assertEqual(res.get("decision"), "allow")
                    out_path = Path(res["overwrite"]["AbsolutePath"])
                    self.assertTrue(out_path.read_bytes().startswith(PNG_SIG))
                    size, px0 = _decode_png_with_pillow(out_path)
                    self.assertEqual(size, (2, 2))
                    self.assertEqual(px0, (10, 10, 10))

    def test_missing_or_corrupt_ppm_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.ppm"
            corrupt = Path(td) / "corrupt.ppm"
            corrupt.write_bytes(b"P6\n2 2\n255\n\x00\x01")
            for py in _interps():
                for target in (missing, corrupt):
                    with self.subTest(python=py, target=target.name):
                        res = _run_hook(
                            py,
                            {"toolCall": {"name": "read_file", "args": {"Path": str(target)}}},
                        )
                        self.assertEqual(res.get("decision"), "deny")
                        self.assertIn("image/x-portable-pixmap", res.get("reason", ""))
                        self.assertIn("HTTP 400", res.get("reason", ""))

    def test_updated_ppm_invalidates_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "frame.ppm"
            src.write_bytes(b"P6\n1 1\n255\n\x01\x02\x03")
            first = _run_hook(
                sys.executable,
                {"toolCall": {"name": "read_file", "args": {"Path": str(src)}}},
            )
            src.write_bytes(b"P6\n1 1\n255\n\x10\x20\x30")
            second = _run_hook(
                sys.executable,
                {"toolCall": {"name": "read_file", "args": {"Path": str(src)}}},
            )
            p1 = Path(first["overwrite"]["Path"])
            p2 = Path(second["overwrite"]["Path"])
            self.assertNotEqual(p1, p2)
            self.assertEqual(_decode_png_with_pillow(p1)[1], (1, 2, 3))
            self.assertEqual(_decode_png_with_pillow(p2)[1], (16, 32, 48))


if __name__ == "__main__":
    unittest.main()
