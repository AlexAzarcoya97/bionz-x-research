"""Tests for tools.research.render_tier1_svg across all four Tier-1 maps."""
from __future__ import annotations

import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools.research import render_tier1_svg


class RenderTier1SvgTest(unittest.TestCase):
    def test_all_tier1_maps_render_valid_deterministic_svg(self) -> None:
        for name in sorted(render_tier1_svg.COLLECTORS):
            with self.subTest(map_name=name):
                svg1 = render_tier1_svg.render_map(name)
                svg2 = render_tier1_svg.render_map(name)
                self.assertEqual(svg1, svg2)
                root = ET.fromstring(svg1)
                self.assertTrue(root.tag.endswith("svg"))
                with tempfile.TemporaryDirectory() as tmp:
                    out = Path(tmp) / f"{name}-status.svg"
                    rc = render_tier1_svg.main(["--map", name, "--write", "--out", str(out)])
                    self.assertEqual(rc, 0)
                    self.assertEqual(out.read_text(encoding="utf-8"), svg1)


if __name__ == "__main__":
    unittest.main()
