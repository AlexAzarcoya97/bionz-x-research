"""Offline synthetic unit tests for Layer 4A (mods/film_sims/raw_visual_eval.py)."""
from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

import numpy as np
from PIL import Image

from mods.film_sims import raw_visual_eval as rve
from mods.film_sims import verify_official_luts as vol


class TestRawVisualEval(unittest.TestCase):
    def test_provenance_is_real_camera_capture(self) -> None:
        self.assertEqual(rve.PROVENANCE, "real-camera-capture")

    def test_compute_pixel_de_map_zero_and_regions(self) -> None:
        img = np.zeros((16, 16, 3), dtype=np.float64)
        img[:8, :, :] = 0.85   # highlights
        img[8:, :, :] = 0.05   # shadows
        de_zero, stats_zero = rve.compute_pixel_de_map(img, img)
        self.assertEqual(de_zero.shape, (16, 16))
        self.assertAlmostEqual(stats_zero["mean"], 0.0, places=9)
        self.assertAlmostEqual(stats_zero["pct_gt_5_de00"], 0.0, places=9)

        shifted = img.copy()
        shifted[:8, :, 0] = 0.40  # big highlight color shift
        de_map, stats = rve.compute_pixel_de_map(img, shifted)
        self.assertGreater(stats["highlights_mean"], 10.0)
        self.assertAlmostEqual(stats["shadows_mean"], 0.0, places=6)
        self.assertGreater(stats["pct_gt_5_de00"], 40.0)

    def test_render_de_heatmap_shape_and_clipping(self) -> None:
        de_map = np.array([[0.0, 5.0], [15.0, 40.0]], dtype=np.float64)
        hm = rve.render_de_heatmap(de_map, vmax=15.0)
        self.assertEqual(hm.shape, (2, 2, 3))
        self.assertEqual(hm.dtype, np.uint8)
        # Values >= vmax clamp to identical top stop
        np.testing.assert_array_equal(hm[1, 0], hm[1, 1])

    def test_contact_sheet_and_overview_grid_and_write_confinement(self) -> None:
        ref = np.full((32, 48, 3), 0.5, dtype=np.float64)
        ours = np.full((32, 48, 3), 0.52, dtype=np.float64)
        de_map, stats = rve.compute_pixel_de_map(ref, ours)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            with unittest.mock.patch.object(vol, "WRITE_ROOT", tmp_root):
                sheet1 = rve.build_contact_sheet(
                    ref, ours, de_map, title="scene1 | velvia", stats=stats, out_path=tmp_root / "s1.png"
                )
                sheet2 = rve.build_contact_sheet(
                    ref, ours, de_map, title="scene2 | velvia", stats=stats, out_path=tmp_root / "s2.png"
                )
                ov = rve.build_overview_grid([sheet1, sheet2], tmp_root / "ov.png", cols=1)
                im = Image.open(ov)
                self.assertEqual(im.mode, "RGB")
                self.assertGreater(im.width, 48 * 3)
                self.assertGreater(im.height, 32 * 2)

                rc_bad = rve.main(["--arw", "dummy.arw", "--out-dir", "/tmp/outside-write-root"])
                self.assertEqual(rc_bad, 2)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
