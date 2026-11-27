"""Unit tests for the QEMU WBI media flow runner and clip/SDHC validators."""
from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from tools.research.qemu_media import create_sdhc_fat32_image
from tools.research.qemu_wbi_media_flows import (
    build_high_contrast_jpeg,
    build_wbi_env,
    count_nonblack_pixels,
    export_sd_tree,
    validate_avchd_mts,
    validate_mp4_clip,
)


def _mp4_box(box_type: bytes, body: bytes) -> bytes:
    return struct.pack('>I4s', 8 + len(body), box_type) + body


class QemuWbiMediaFlowUnitTests(unittest.TestCase):
    def test_build_wbi_env_sets_f01_contracts_without_force_probes(self):
        env = build_wbi_env(
            run_dir=Path('/tmp/run'),
            sd_image=Path('/tmp/sd.img'),
            sd_sha256='0' * 64,
            qmp_sock=Path('/tmp/qmp.sock'),
            ser_sock=Path('/tmp/ser.sock'),
            ulogio=Path('/tmp/ulogio.bin'),
        )
        for key in (
            'STILL_CAPTURE',
            'ZMA1_STARTUP',
            'ZMA1_JPEG_FILL',
            'ZMA1_JPEG_DECODE',
            'MOVIE_CODEC_HLE',
            'SUBMICRO_LENS_POWER',
            'SD_UHS_U3',
            'LIVEVIEW_SOURCE',
            'REAR_CONTROLS',
            'SHUTTER_EDGE_IRQ',
            'PERIPHERALS',
            'CLKRST_MODEL',
        ):
            self.assertIn(key, env)
        self.assertEqual(env['HDMI_PLUGGED'], '0')
        self.assertEqual(env['EMOUNT_LENS'], 'none')
        self.assertNotIn('GATE_FORCE_PROBE', env)
        self.assertNotIn('ENTRY_FORCE_PROBE', env)

    def test_validate_mp4_clip_accepts_valid_and_rejects_incomplete(self):
        valid = (
            _mp4_box(b'ftyp', b'mp42\x00\x00\x00\x00mp42isom')
            + _mp4_box(b'moov', b'\x00' * 16)
            + _mp4_box(b'mdat', b'\x00' * 32)
        )
        res = validate_mp4_clip(valid)
        self.assertEqual(res['format'], 'MP4')
        self.assertEqual([b[0] for b in res['boxes']], ['ftyp', 'moov', 'mdat'])

        with self.assertRaises(ValueError):
            validate_mp4_clip(_mp4_box(b'ftyp', b'mp42\x00\x00\x00\x00'))
        with self.assertRaises(ValueError):
            validate_mp4_clip(b'\x00\x00\x00\x04ftyp')

    def test_validate_avchd_mts_checks_bdav_192b_packets(self):
        pkt = b'\x00\x00\x00\x01\x47' + b'\x00' * 187
        res = validate_avchd_mts(pkt * 3)
        self.assertEqual(res['format'], 'AVCHD_MTS')
        self.assertEqual(res['packets'], 3)

        bad_sync = b'\x00\x00\x00\x01\x00' + b'\x00' * 187
        with self.assertRaises(ValueError):
            validate_avchd_mts(pkt + bad_sync)
        with self.assertRaises(ValueError):
            validate_avchd_mts(b'\x47' * 188)

    def test_sdhc_seed_and_export_round_trip(self):
        jpg = build_high_contrast_jpeg(320, 240)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sd_img = root / 'sd.img'
            create_sdhc_fat32_image(
                sd_img,
                size_gib=4,
                files={'DCIM/100MSDCF/DSC00001.JPG': jpg},
            )
            exported = root / 'export'
            files = export_sd_tree(sd_img, exported)
            self.assertEqual(files, ['DCIM/100MSDCF/DSC00001.JPG'])
            self.assertEqual((exported / 'DCIM/100MSDCF/DSC00001.JPG').read_bytes(), jpg)

    def test_count_nonblack_pixels(self):
        with tempfile.TemporaryDirectory() as td:
            ppm = Path(td) / 'frame.ppm'
            # 2x2 P6 PPM: 1 black pixel, 3 non-black pixels
            ppm.write_bytes(b'P6\n2 2\n255\n' + b'\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03')
            self.assertEqual(count_nonblack_pixels(ppm), 3)


if __name__ == '__main__':
    unittest.main()
