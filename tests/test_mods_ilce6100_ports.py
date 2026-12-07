"""Offline integrity tests for ILCE-6100 FW 1.00 mod ports and manifest."""

from __future__ import annotations

import hashlib
import json
import struct
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
MODS_DIR = REPO_ROOT / "mods" / "ilce_6100"
LAYOUT_PATH = REPO_ROOT / "tools" / "native_camera" / "mlv2" / "reference_layout_a6100.txt"


class TestModsIlce6100Ports(unittest.TestCase):
    def test_manifest_matches_files_and_smod_headers(self):
        manifest = json.loads((MODS_DIR / "manifest.json").read_text())
        self.assertEqual(manifest["target"], "ILCE-6100")
        self.assertEqual(manifest["firmware"], "1.00")

        expected_mods = {
            "Arrivederci.mod",
            "BitrateBoost.mod",
            "Cine422.mod",
            "DcvSoft.mod",
            "MenuTouchFull.mod",
            "ModsTabLook.mod",
            "PhotonBin6MP.mod",
            "PictureProfileUnlock.mod",
            "RearLcd60fps.mod",
            "SLog3Ext.mod",
            "SilentShutterUnlock.mod",
        }
        self.assertEqual(set(manifest["files"].keys()), expected_mods)

        for name, meta in manifest["files"].items():
            p = MODS_DIR / name
            self.assertTrue(p.is_file(), f"missing {name}")
            blob = p.read_bytes()
            self.assertEqual(len(blob), meta["bytes"], name)
            self.assertEqual(hashlib.sha256(blob).hexdigest(), meta["sha256"], name)
            magic, ver = struct.unpack_from("<II", blob, 0)
            self.assertEqual(magic, 0x444F4D53, f"{name} bad SMOD magic")
            self.assertEqual(ver, 2, f"{name} expected SMOD v2")

    def test_reference_layout_has_required_libraries(self):
        text = LAYOUT_PATH.read_text()
        for lib in ("libbackup.so", "libtestcmd.so", "libSysDef.so", "libObj.so", "viewUnified2.so", "CautionConfig.so"):
            self.assertIn(f"/usr/lib/{lib}", text)


if __name__ == "__main__":
    unittest.main()
