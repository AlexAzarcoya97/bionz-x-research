"""M1 tests: Fujifilm 3-space detection, ACES/S-Log3 bridge, paired stock solver."""
from __future__ import annotations

import inspect
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import numpy as np
except ImportError:  # pragma: no cover - exercised by stdlib-only interpreters
    np = None

ROOT = Path(__file__).resolve().parents[1]
CONVERTER = ROOT / "apps/lut-converter"
if np is not None and str(CONVERTER) not in sys.path:
    sys.path.insert(0, str(CONVERTER))

if np is not None:
    from lut_core import aces_fuji as af
    from lut_core.color import rgb_to_xyz_matrix, slog3_decode, slog3_encode
    from lut_core.cube import Cube, parse_cube
    from mods.film_sims import lut_bridge as lb
else:  # pragma: no cover
    af = lb = None


def _cube_from_function(fn, n=5, title="test"):
    ax = np.linspace(0.0, 1.0, n)
    u = np.stack(np.meshgrid(ax, ax, ax, indexing="ij"), -1)
    return Cube(n, np.zeros(3), np.ones(3), fn(u), title)


def _fuji_text(gamma: str, gamut: str, size: int = 2, maker: bool = True) -> str:
    lines = []
    if maker:
        lines.append("#FUJIFILM Corporation")
    lines += [f"#Gamma:{gamma}", f"#Gamut:{gamut}", f"LUT_3D_SIZE {size}"]
    lines += ["0 0 0"] * (size ** 3)
    return "\n".join(lines) + "\n"


@unittest.skipIf(np is None, "numpy required for the Fujifilm bridge")
class TestFujiDetection(unittest.TestCase):
    def test_three_spaces_detected_from_official_headers(self):
        cases = {
            ("F-Log to PROVIA", "F-Gamut to ITU-R BT.709"): "flog-rec2020",
            ("F-Log2 to CLASSIC CHROME", "F-Gamut to ITU-R BT.709"): "flog2-rec2020",
            ("F-Log2 C to CLASSIC CHROME", "F-GamutC to ITU-R BT.709"): "flog2c-fgamutc",
        }
        for (gamma, gamut), key in cases.items():
            with self.subTest(key=key):
                text = _fuji_text(gamma, gamut)
                space = af.detect_fuji_space(parse_cube(text), text)
                self.assertEqual(space.key, key)

    def test_title_metadata_can_decide_when_header_is_absent(self):
        cube = _cube_from_function(lambda u: u, title="F-Log2 C F-Gamut C conversion")
        self.assertEqual(af.detect_fuji_space(cube).key, "flog2c-fgamutc")

    def test_fails_closed_on_ambiguous_or_contradictory_input(self):
        cases = {
            "identity without evidence": None,
            "maker without gamut": "#FUJIFILM Corporation\n#Gamma:F-Log2 to PROVIA\nLUT_3D_SIZE 2\n"
                                   + "0 0 0\n" * 8,
            "gamma without maker": "#Gamma:F-Log2 to PROVIA\n#Gamut:F-Gamut to ITU-R BT.709\nLUT_3D_SIZE 2\n"
                                   + "0 0 0\n" * 8,
            "F-Log with F-Gamut C": _fuji_text("F-Log to PROVIA", "F-GamutC to ITU-R BT.709"),
            "F-Log2 C with F-Gamut": _fuji_text("F-Log2 C to PROVIA", "F-Gamut to ITU-R BT.709"),
            "unknown gamma": _fuji_text("LogC4 to PROVIA", "F-Gamut to ITU-R BT.709"),
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                cube = parse_cube(text) if text else _cube_from_function(lambda u: u)
                with self.assertRaises(af.FujiSpaceError):
                    af.detect_fuji_space(cube, text)

    def test_non_unit_domain_and_unknown_override_are_refused(self):
        text = _fuji_text("F-Log2 to PROVIA", "F-Gamut to ITU-R BT.709")
        cube = parse_cube(text.replace("LUT_3D_SIZE 2", "LUT_3D_INPUT_RANGE 0.1 0.9\nLUT_3D_SIZE 2"))
        with self.assertRaises(af.FujiSpaceError):
            af.detect_fuji_space(cube, text)
        with self.assertRaises(af.FujiSpaceError):
            af.detect_fuji_space(parse_cube(text), text, override="slog3")


@unittest.skipIf(np is None, "numpy required for the Fujifilm bridge")
class TestGamutAndBridge(unittest.TestCase):
    def test_documented_composed_matrix_is_used_for_f_gamut_c(self):
        np.testing.assert_allclose(
            af.gamut_matrix("F-Gamut C", "S-Gamut3.Cine"), af.SGAMUT3CINE_TO_FGAMUTC,
            atol=1e-9)
        np.testing.assert_allclose(
            af.gamut_matrix("S-Gamut3.Cine", "F-Gamut C"),
            np.linalg.inv(af.SGAMUT3CINE_TO_FGAMUTC), atol=1e-9)
        np.testing.assert_allclose(
            af.aces_matrix("F-Gamut C") @ np.linalg.inv(af.AP0_TO_FGAMUTC),
            np.eye(3), atol=1e-12)

    def test_primaries_route_for_rec2020_and_identity_pairs(self):
        expected = np.linalg.inv(rgb_to_xyz_matrix("S-Gamut3.Cine")) @ rgb_to_xyz_matrix("Rec.2020")
        np.testing.assert_allclose(af.gamut_matrix("Rec.2020", "S-Gamut3.Cine"), expected, atol=1e-12)
        for name in ("Rec.2020", "F-Gamut C", "S-Gamut3.Cine", "S-Gamut3"):
            np.testing.assert_allclose(af.gamut_matrix(name, name), np.eye(3), atol=1e-12)
            np.testing.assert_allclose(af.gamut_matrix(name, "S-Gamut3").sum(axis=1), 1.0, atol=3e-6)
            np.testing.assert_allclose(af.gamut_matrix(name, "S-Gamut3.Cine").sum(axis=1), 1.0, atol=3e-6)
        np.testing.assert_allclose(
            af.gamut_matrix("Rec.2020", "S-Gamut3"),
            af.gamut_matrix("S-Gamut3.Cine", "S-Gamut3") @ af.gamut_matrix("Rec.2020", "S-Gamut3.Cine"),
            atol=1e-12)

    def test_unevidenced_aces_matrix_fails_closed(self):
        with self.assertRaises(af.UnknownMatrixError):
            af.aces_matrix("Rec.2020")
        with self.assertRaises(af.UnknownMatrixError):
            af.source_to_aces_matrix("Rec.2020")

    def test_neutral_axis_and_ev_variants(self):
        for key, space in af.FUJI_SPACES.items():
            for target in ("S-Gamut3.Cine", "S-Gamut3"):
                with self.subTest(space=key, target=target):
                    zero = af.FujiBridge(space, target, 0.0)
                    self.assertAlmostEqual(zero.exposure, 1.0, places=12)
                    code = space.encode(np.array([0.18, 0.18, 0.18]))
                    out = zero.fuji_to_slog3(code)
                    np.testing.assert_allclose(out, slog3_encode(np.array([0.18] * 3)), atol=5e-6)
                    minus = af.FujiBridge(space, target, -1.0)
                    decoded = slog3_decode(minus.fuji_to_slog3(code))
                    np.testing.assert_allclose(decoded, [0.09] * 3, atol=2e-5)

    def test_bridge_round_trip_and_stage_route(self):
        space = af.FUJI_SPACES["flog2c-fgamutc"]
        bridge = af.FujiBridge(space, "S-Gamut3.Cine", 0.0, kelvin_body="x-e5")
        lin = np.array([[0.18] * 3, [0.02, 0.05, 0.09], [0.6, 0.5, 0.4]])
        codes = space.encode(lin)
        rt = bridge.slog3_to_fuji(bridge.fuji_to_slog3(codes))
        np.testing.assert_allclose(rt, codes, atol=1e-9)
        stages = [s["stage"] for s in bridge.route()]
        self.assertIn("f_gamut_c_to_aces_ap0", stages)
        self.assertIn("aces_ap0_to_sony", stages)
        self.assertIn("fuji_kelvin_map", stages)
        self.assertIn("E0682", bridge.report()["evidence"]["e0682"])
        self.assertIn("cam_to_srgb", bridge.report()["evidence"]["e0682"])

    def test_bridge_cube_rebases_the_input_domain(self):
        look = _cube_from_function(lambda u: np.clip(u * 0.5, 0.0, 1.0), n=5)
        bridged = af.bridge_cube(look, "S-Gamut3", 0.0, source=af.FUJI_SPACES["flog2c-fgamutc"])
        ax = np.linspace(0.0, 1.0, 5)
        grid = np.stack(np.meshgrid(ax, ax, ax, indexing="ij"), -1).reshape(-1, 3)
        np.testing.assert_allclose(
            bridged.cube.sample(grid),
            np.clip(bridged.bridge.slog3_to_fuji(grid) * 0.5, 0.0, 1.0), atol=1e-12)
        self.assertIn("S-Log3", bridged.cube.title)

    def test_kelvin_map_is_opt_in_and_fails_closed(self):
        self.assertIsNone(af.kelvin_map_gains(None))
        gains = af.kelvin_map_gains("X-E5")
        self.assertAlmostEqual(float(gains[0]), 1.0413, places=3)
        self.assertAlmostEqual(float(gains[2]), 0.9319, places=3)
        self.assertAlmostEqual(float(af.LUMINANCE_WEIGHTS @ gains), 1.0, places=12)
        with self.assertRaises(ValueError):
            af.kelvin_map_gains("x-t5")


@unittest.skipIf(np is None, "numpy required for the Fujifilm bridge")
class TestPairedStockSolver(unittest.TestCase):
    def test_recovers_relative_matrix_and_preserves_neutral(self):
        rng = np.random.default_rng(7)
        src = rng.random((500, 3))
        truth = np.array([[1.05, -0.03, -0.02], [-0.02, 1.02, 0.0], [0.01, -0.05, 1.04]])
        truth /= truth.sum(axis=1)[:, None]
        dst = src @ truth.T
        solve = lb.solve_paired_stock_to_fuji(src, dst)
        self.assertLess(solve.report["rmse_scene"], 5e-3)
        np.testing.assert_allclose(solve.matrix, truth, atol=2e-3)
        q10 = solve.matrix_q10()
        self.assertEqual([sum(q10[r * 3:r * 3 + 3]) for r in range(3)], [1024, 1024, 1024])
        neutral = np.stack([np.linspace(0.05, 0.95, 11)] * 3, -1)
        np.testing.assert_allclose(solve.render(neutral), neutral, atol=2e-4)

    def test_solver_is_scene_referred_and_never_applies_cam_to_srgb(self):
        for fn in (lb.solve_paired_stock_to_fuji, lb._fit_forward_matrix, lb._pin_neutral_axis):
            self.assertNotIn("cam_to_srgb(", inspect.getsource(fn))
        wrapped = lb.RelativeStillMatrix(tuple([1024, 0, 0, 0, 1024, 0, 0, 0, 1024]))
        self.assertIn("E0682", wrapped.provenance)
        self.assertEqual(len(wrapped.q10), 9)

    def test_end_to_end_fuji_cube_fit_reports_the_bridge(self):
        text = _fuji_text("F-Log2 C to CLASSIC CHROME", "F-GamutC to ITU-R BT.709")
        cube = parse_cube(text)
        stock = {
            "ec_stock": [((38 + i * 9) << 6) for i in range(96)],
            "fc_stock": [min(1023, 9 + i * 11) for i in range(96)],
            "a0_stock": [1241, -205, -12, 62, 1116, -154, 30, -251, 1245],
            "a1_stock": [0] * 9,
            "b2_stock": [0] * 9,
        }
        fitted = lb.fit_fuji_cube_to_isp(cube, stock, target="S-Gamut3.Cine", ev=-1.0, text=text)
        self.assertEqual(fitted.report["fuji_bridge"]["source"], "flog2c-fgamutc")
        self.assertEqual(fitted.report["fuji_bridge"]["target"], "S-Gamut3.Cine")
        self.assertEqual(fitted.report["fuji_bridge"]["ev"], -1.0)
        self.assertEqual(len(fitted.ec_sim), 96)

    def test_cli_flag_defaults_off_and_wires_the_bridge(self):
        from lut_cli.__main__ import main

        text = _fuji_text("F-Log2 to PROVIA", "F-Gamut to ITU-R BT.709", size=2)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "f.cube").write_text(text, encoding="utf-8")
            rc = main(["--fuji-bridge", "both", "--fuji-ev", "0",
                       "-o", str(folder), str(folder / "f.cube")])
            self.assertEqual(rc, 0)
            report = (folder / "f-slog3-s-gamut3-cine-ev0.report.json").read_text(encoding="utf-8")
            self.assertIn('"kelvin_map": null', report)
            self.assertTrue((folder / "f-slog3-s-gamut3-ev0.cube").is_file())
            rc = main(["--fuji-bridge", "cine", "--fuji-kelvin-map", "x-e5",
                       "-o", str(folder), str(folder / "f.cube")])
            self.assertEqual(rc, 0)
            report = (folder / "f-slog3-s-gamut3-cine-ev0.report.json").read_text(encoding="utf-8")
            self.assertIn('"kelvin_map": "x-e5"', report)
            with self.assertRaises(SystemExit):
                main(["--fuji-kelvin-map", "x-e5", str(folder / "f.cube")])


if __name__ == "__main__":
    unittest.main()
