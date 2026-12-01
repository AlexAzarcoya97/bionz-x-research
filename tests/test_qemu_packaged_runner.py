"""Offline checks for the headless packaged QEMU runner (QM-1)."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tools.research import qemu_packaged_runner as runner


class PackagedPresetTests(unittest.TestCase):
    def test_data_dir_requires_a_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                runner.resolve_packaged_data_dir(Path(tmp))

    def test_data_dir_is_resolved_from_the_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            (root / "manifest.json").write_text("{}\n")
            self.assertEqual(runner.resolve_packaged_data_dir(root), root.resolve())

    def test_receipt_inside_the_data_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            (data / "manifest.json").write_text("{}\n")
            with self.assertRaises(SystemExit):
                runner.main(["--out-dir", str(data / "run"), "--data-dir", str(data)])

    def test_loadvm_requires_a_snapshot_overlay(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            (data / "manifest.json").write_text("{}\n")
            with self.assertRaises(SystemExit):
                runner.main(["--out-dir", str(Path(tmp) / "run"), "--data-dir", str(data),
                             "--loadvm", "ready"])

    def test_mod_requires_the_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            (data / "manifest.json").write_text("{}\n")
            mod = Path(tmp) / "x.mod"
            mod.write_bytes(b"mod")
            with self.assertRaises(SystemExit):
                runner.main(["--out-dir", str(Path(tmp) / "run"), "--data-dir", str(data),
                             "--mod", str(mod), "--no-loader"])

    def test_parser_defaults_are_the_packaged_conventions(self):
        args = runner.build_parser().parse_args(["--out-dir", "x"])
        self.assertEqual(args.mode, "boot")
        self.assertTrue(args.nfc_rfdet_idle)
        self.assertTrue(args.norandmaps)
        self.assertFalse(args.packaged)


class ReceiptHelpersTests(unittest.TestCase):
    def test_fingerprint_tree_reports_a_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.bin").write_bytes(b"one")
            before = runner.fingerprint_tree(root)
            self.assertEqual(before["a.bin"]["size"], 3)
            (root / "a.bin").write_bytes(b"three")
            after = runner.fingerprint_tree(root)
            self.assertNotEqual(before, after)
            self.assertEqual(after["a.bin"]["size"], 5)

    def test_jpeg_core_size_spans_dqt_to_eoi(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "core.jpg"
            path.write_bytes(b"\xff\xd8\xff\xdb" + b"abc" + b"\xff\xc0" + b"xy"
                             + b"\xff\xda" + b"zz" + b"\xff\xd9")
            info = runner.jpeg_core_size(path)
            self.assertEqual(info["dqt_offset"], 2)
            self.assertEqual(info["eoi_offset"], 15)
            self.assertEqual(info["core_bytes"], 15)
            self.assertEqual(info["file_bytes"], 17)

    def test_jpeg_core_size_without_markers_is_null(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.jpg"
            path.write_bytes(b"not a jpeg")
            info = runner.jpeg_core_size(path)
            self.assertIsNone(info["core_bytes"])


if __name__ == "__main__":
    unittest.main()
