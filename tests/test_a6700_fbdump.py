"""Unit tests for tools/research/a6700_fbdump.py (Stage-0 framebuffer dump).

Constructed fixtures only (in-memory buffers and a fake HMP socket); no QEMU,
no camera, no live socket.  PNG validity is verified by parsing the file back
with struct/zlib, and the capture path is exercised end-to-end against a fake
unix-socket that emulates the QEMU monitor prompt.
"""
import contextlib
import hashlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

from tools.research import a6700_fbdump as fb


def rgba4444_bytes(pixels, stride_px=None, width=None, height=None,
                   pad=b"\xff\xff"):
    """Pack rows of 16-bit RGBA4444 pixel ints into raw bytes with a stride."""
    stride_px = stride_px or width
    out = b""
    for y in range(height):
        row = b"".join(struct.pack("<H", pixels[y * width + x])
                       for x in range(width))
        out += row + pad * (stride_px - width)
    return out


class PixelConversionTests(unittest.TestCase):
    def test_rgba4444_roundtrip(self):
        # R in bits 15..12, G 11..8, B 7..4, A 3..0 (display-output-path.md 1).
        pixels = [0xF00F, 0x0AF0, 0x1234, 0x0000, 0x00FF, 0x7770]
        raw = rgba4444_bytes(pixels, width=3, height=2)
        rgba = fb.convert_to_rgba(raw, "rgba4444", 3, 2, 3)
        expect = bytes([
            0xFF, 0x00, 0x00, 0xFF,   # 0xF00F opaque red (E0074: red = 0xF00F)
            0x00, 0xAA, 0xFF, 0x00,   # 0x0AF0: G=0xA, B=0xF, A=0
            0x11, 0x22, 0x33, 0x44,   # 0x1234: every nibble expanded x0x11
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xFF, 0xFF,   # 0x00FF: transparent white
            0x77, 0x77, 0x77, 0x00,
        ])
        self.assertEqual(rgba, expect)

    def test_rgba8888_roundtrip(self):
        # 32 bpp register value 0xRRGGBBAA stored little-endian (bytes AA BB GG RR).
        raw = struct.pack("<I", 0x11223344) + struct.pack("<I", 0xFF0000F0)
        rgba = fb.convert_to_rgba(raw, "rgba8888", 2, 1, 2)
        self.assertEqual(rgba, bytes([0x11, 0x22, 0x33, 0x44,
                                      0xFF, 0x00, 0x00, 0xF0]))

    def test_stride_is_skipped(self):
        # width 4, stride 6: pad columns must not leak into the image.
        pixels = [0x1111] * 8  # 2 rows x 4 px
        raw = rgba4444_bytes(pixels, stride_px=6, width=4, height=2,
                             pad=b"\xde\xad")
        self.assertEqual(len(raw), 6 * 2 * 2)  # stride_px * bpp * height
        rgba = fb.convert_to_rgba(raw, "rgba4444", 4, 2, 6)
        # every output pixel is 0x11 per channel
        self.assertEqual(set(rgba), {0x11})
        self.assertEqual(len(rgba), 4 * 2 * 4)

    def test_geometry_validation(self):
        raw = b"\x00" * 16
        with self.assertRaises(ValueError):
            fb.convert_to_rgba(raw, "rgba4444", 0, 2, 2)
        with self.assertRaises(ValueError):
            fb.convert_to_rgba(raw, "rgba4444", 4, 2, 2)   # stride < width
        with self.assertRaises(ValueError):
            fb.convert_to_rgba(raw, "rgba4444", 4, 2, 8)  # too short
        with self.assertRaises(ValueError):
            fb.require_format("rgb565")


class UniformDetectionTests(unittest.TestCase):
    def test_all_zero(self):
        raw = b"\x00" * (640 * 2 * 4)
        a = fb.analyze_buffer(raw, "rgba4444", 640, 4, 640)
        self.assertTrue(a["all_zero"])
        self.assertTrue(a["uniform"])
        self.assertEqual(a["first_pixel"], "0x0000")
        self.assertEqual(a["nonzero_pixels"], 0)
        self.assertEqual(a["total_pixels"], 640 * 4)

    def test_uniform_fill(self):
        # one GPE FillRect worth of 0xF00F: uniform but not zero
        raw = struct.pack("<H", 0xF00F) * (640 * 480)
        a = fb.analyze_buffer(raw, "rgba4444", 640, 480, 640)
        self.assertFalse(a["all_zero"])
        self.assertTrue(a["uniform"])
        self.assertEqual(a["first_pixel"], "0xf00f")
        self.assertEqual(a["nonzero_pixels"], 640 * 480)

    def test_mixed_content(self):
        pixels = [0x0000, 0xF00F, 0x0000, 0x0AF0]
        raw = rgba4444_bytes(pixels, width=4, height=1)
        a = fb.analyze_buffer(raw, "rgba4444", 4, 1, 4)
        self.assertFalse(a["all_zero"])
        self.assertFalse(a["uniform"])
        self.assertEqual(a["first_pixel"], "0x0000")
        self.assertEqual(a["nonzero_pixels"], 2)


class PngTests(unittest.TestCase):
    def test_png_validity_and_roundtrip(self):
        rgba = bytes([0x10, 0x20, 0x30, 0x40] * 6)  # 2x3
        with tempfile.TemporaryDirectory() as d:
            png = Path(d) / "f.png"
            fb.write_png(png, rgba, 2, 3)
            data = png.read_bytes()
            # signature and chunk structure parsed back by hand (struct/zlib)
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
            w, h, depth, ctype, comp, filt, inter = struct.unpack(
                ">IIBBBBB", data[16:29])
            self.assertEqual((w, h, depth, ctype), (2, 3, 8, 6))
            self.assertEqual((comp, filt, inter), (0, 0, 0))
            back, bw, bh = fb.read_png_rgba(png)  # verifies CRCs and filters
            self.assertEqual((bw, bh), (2, 3))
            self.assertEqual(back, rgba)

    def test_png_length_checked(self):
        with self.assertRaises(ValueError):
            fb.write_png(Path("/nonexistent/x.png"), b"\x00" * 7, 2, 3)


class PmemsaveCommandTests(unittest.TestCase):
    def test_low_alias_address_and_size(self):
        # low DRAM alias: RAM_BASE 0x4_0000_0000 + PA (gpe-draw-contract-verify.md 5.2)
        cmd = fb.pmemsave_command(0x12340000, 640 * 2 * 480,
                                  Path("/tmp/x/osd-0.raw"))
        self.assertEqual(cmd, "pmemsave 0x412340000 614400 /tmp/x/osd-0.raw")

    def test_rejects_space_in_path(self):
        with self.assertRaises(ValueError):
            fb.pmemsave_command(0, 4, Path("/tmp/has space/raw"))

    def test_rejects_bad_window(self):
        with self.assertRaises(ValueError):
            fb.pmemsave_command(-1, 4, Path("/tmp/x"))
        with self.assertRaises(ValueError):
            fb.pmemsave_command(0, 0, Path("/tmp/x"))


class FakeSocket:
    """Emulates the QEMU HMP unix socket for the capture path.

    Serves the banner, answers each ``pmemsave <addr> <size> <file>`` by
    writing ``fill(size)`` bytes to the file (a monitor does the same against
    guest RAM), and always returns the ``(qemu)`` prompt so the client drains.
    """

    def __init__(self, fill=None):
        self.sent = []
        self.pending = [b"QEMU 10.0.0 monitor - type 'help' for more "
                        b"information\n(qemu) "]
        self.fill = fill or (lambda n: bytes(range(256)) * (n // 256 + 1))

    def recv(self, _n):
        if not self.pending:
            raise AssertionError("recv with nothing pending: prompt not served")
        return self.pending.pop(0)

    def sendall(self, data):
        cmd = data.decode().strip()
        self.sent.append(cmd)
        parts = cmd.split()
        if parts[0] != "pmemsave" or len(parts) != 4:
            raise AssertionError(f"unexpected HMP command: {cmd!r}")
        size, path = int(parts[2]), Path(parts[3])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.fill(size)[:size])
        self.pending.append(cmd.encode() + b"\n(qemu) ")

    def close(self):
        self.closed = True


class HmpClientTests(unittest.TestCase):
    def _client(self, fake):
        # tests wire a fake socket directly, so consume the banner the way
        # HmpClient.connect() does on a real socket.
        client = fb.HmpClient(fake)
        client.transcript.append(client._recv_until_prompt())
        return client

    def test_refuses_non_pmemsave(self):
        client = self._client(FakeSocket())
        with self.assertRaises(ValueError):
            client.command("stop")
        with self.assertRaises(ValueError):
            client.command("cont")
        with self.assertRaises(ValueError):
            client.command("savevm t5")
        self.assertEqual(client.sock.sent, [])

    def test_pmemsave_roundtrip_and_drain(self):
        fake = FakeSocket()
        client = self._client(fake)
        with tempfile.TemporaryDirectory() as d:
            raw = Path(d) / "osd.raw"
            client.command(fb.pmemsave_command(0x12340000, 8, raw))
            self.assertEqual(len(fake.sent), 1)
            self.assertTrue(raw.exists())
            # banner + one command echo, both drained into the transcript
            self.assertEqual(len(client.transcript), 2)
            self.assertIn("(qemu)", client.transcript[0])
            self.assertIn("(qemu)", client.transcript[1])
        client.close()


class CaptureTests(unittest.TestCase):
    def _client(self, fake):
        client = fb.HmpClient(fake)
        client.transcript.append(client._recv_until_prompt())  # banner
        return client

    def _capture(self, fill=None, regions=None):
        fake = FakeSocket(fill)
        client = self._client(fake)
        out_dir = Path(self._d)
        regions = regions or [fb.region_from_preset(
            "a6700-ui-osd:0x12340000")]
        results = fb.capture(client, regions, out_dir, guest_time=9.5)
        return client, out_dir, results

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._d = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def test_capture_preset_end_to_end(self):
        client, out_dir, results = self._capture()
        r = results[0]
        # one pmemsave per region, at the low-alias address
        self.assertEqual(len(client.sock.sent), 1)
        self.assertTrue(client.sock.sent[0].startswith("pmemsave 0x412340000"))
        self.assertTrue((out_dir / "a6700-ui-osd.raw").exists())
        self.assertTrue((out_dir / "a6700-ui-osd.png").exists())
        receipt = json.loads((out_dir / "a6700-ui-osd.receipt.json").read_text())
        self.assertEqual(receipt["pa"], "0x12340000")
        self.assertEqual(receipt["ram_base"], "0x400000000")
        self.assertEqual(receipt["format"], "rgba4444")
        self.assertEqual(receipt["width"], 640)
        self.assertEqual(receipt["guest_time_s"], 9.5)
        self.assertIn("display-output-path.md", receipt["source"])
        self.assertIn("pmemsave", receipt["hmp_transcript"][1])
        # the fake writes a varied pattern: non-uniform, no zero byte
        self.assertFalse(r.analysis["all_zero"])
        self.assertFalse(r.analysis["uniform"])
        self.assertEqual(r.analysis["total_pixels"], 640 * 480)
        # the PNG decodes back to the raw bytes
        back, w, h = fb.read_png_rgba(out_dir / "a6700-ui-osd.png")
        self.assertEqual((w, h), (640, 480))

    def test_capture_reports_all_zero(self):
        client, out_dir, results = self._capture(fill=lambda n: b"\x00" * n)
        self.assertTrue(results[0].analysis["all_zero"])
        self.assertTrue(results[0].analysis["uniform"])

    def test_capture_refuses_cross_body_preset(self):
        with self.assertRaises(ValueError):
            fb.region_from_preset("a6400-hw-osd-a")
        # and inside capture(), even if a Region object is forged
        client = self._client(FakeSocket())
        region = fb.parse_region_spec("fake:0x23A80000:rgba4444:640x480:640")
        region.cross_body = True
        with self.assertRaises(ValueError):
            fb.capture(client, [region], Path(self._d), None)

    def test_preset_without_pa_is_refused(self):
        with self.assertRaises(ValueError):
            fb.region_from_preset("a6700-ui-osd")
        with self.assertRaises(ValueError):
            fb.region_from_preset("no-such-preset")

    def test_region_spec_parsing(self):
        r = fb.parse_region_spec("test:0x2000:rgba8888:8x4:8")
        self.assertEqual((r.pa, r.fmt, r.width, r.height, r.stride_px),
                         (0x2000, "rgba8888", 8, 4, 8))
        with self.assertRaises(ValueError):
            fb.parse_region_spec("bad:0x2000:rgba8888:8x4")      # missing field
        with self.assertRaises(ValueError):
            fb.parse_region_spec("a6700-ui-osd:0x1:rgba4444:8x4:8")  # name clash

    def test_capture_size_mismatch_fails_closed(self):
        class ShortFake(FakeSocket):
            def sendall(self, data):
                cmd = data.decode().strip()
                parts = cmd.split()
                Path(parts[3]).write_bytes(b"\x00" * (int(parts[2]) - 1))
                self.sent.append(cmd)
                self.pending.append(b"(qemu) ")
        client = self._client(ShortFake())
        with self.assertRaises(RuntimeError):
            fb.capture(client, [fb.region_from_preset("a6700-ui-osd:0x1000")],
                       Path(self._d), 9.5)


class GuestTimeGuardTests(unittest.TestCase):
    def _log(self, text):
        path = Path(self._d) / "uart0.log"
        path.write_text(text)
        return path

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._d = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def test_refuses_early_guest_time(self):
        log = self._log("[    3.200000] kernel boot\n")
        with self.assertRaises(SystemExit):
            fb.check_guest_time(log, assume_ok=False)

    def test_allows_late_guest_time(self):
        log = self._log("[    1.000000] early\n[    9.530000] later\n")
        self.assertEqual(fb.check_guest_time(log, assume_ok=False), 9.53)

    def test_requires_log_or_acknowledgement(self):
        with self.assertRaises(SystemExit):
            fb.check_guest_time(None, assume_ok=False)
        self.assertIsNone(fb.check_guest_time(None, assume_ok=True))

    def test_missing_timestamp_refused(self):
        with self.assertRaises(SystemExit):
            fb.check_guest_time(self._log("no timestamps here\n"), False)


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._d = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _stdout(self, fn):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fn()
        return rc, buf.getvalue()

    def test_convert_cli(self):
        pixels = [0xF00F] * (4 * 2)
        raw = rgba4444_bytes(pixels, width=4, height=2)
        raw_path = self._d / "frame.raw"
        raw_path.write_bytes(raw)
        png = self._d / "frame.png"
        rc, out = self._stdout(lambda: fb.main([
            "convert", str(raw_path), "--format", "rgba4444",
            "--width", "4", "--height", "2", "--out", str(png)]))
        self.assertEqual(rc, 0)
        self.assertIn("uniform=True", out)
        self.assertIn("first_pixel=0xf00f", out)
        rgba, w, h = fb.read_png_rgba(png)
        self.assertEqual((w, h), (4, 2))

    def test_convert_cli_with_preset(self):
        # a6400 hardware preset geometry (640x480 rgba4444), all-zero raw
        raw_path = self._d / "osd_a.bin"
        raw_path.write_bytes(b"\x00" * (640 * 480 * 2))
        png = self._d / "osd_a.png"
        rc, out = self._stdout(lambda: fb.main([
            "convert", str(raw_path), "--preset", "a6400-hw-osd-a",
            "--out", str(png)]))
        self.assertEqual(rc, 0)
        self.assertIn("all_zero=True", out)
        self.assertIn("E0074", out)          # provenance echoed
        self.assertIn("cross-body", out)
        rgba, w, h = fb.read_png_rgba(png)
        self.assertEqual((w, h), (640, 480))
        self.assertEqual(set(rgba), {0})

    def test_convert_receipt(self):
        raw_path = self._d / "f.raw"
        raw_path.write_bytes(b"\x00" * 16)
        receipt = self._d / "r.json"
        fb.main(["convert", str(raw_path), "--format", "rgba4444",
                 "--width", "4", "--height", "2", "--stride", "4",
                 "--out", str(self._d / "f.png"), "--receipt", str(receipt)])
        payload = json.loads(receipt.read_text())
        self.assertEqual(payload["width"], 4)
        self.assertEqual(payload["stride_px"], 4)
        self.assertEqual(payload["raw_sha256"],
                          hashlib.sha256(b"\x00" * 16).hexdigest())

    def test_list_presets(self):
        rc, out = self._stdout(lambda: fb.main(["list-presets"]))
        self.assertEqual(rc, 0)
        self.assertIn("a6700-ui-osd", out)
        self.assertIn("[U]", out)                      # unknown a6700 PA marked
        self.assertIn("display-output-path.md 2.2", out)  # provenance cited
        self.assertIn("a6400-hw-osd-a", out)
        self.assertIn("cross-body", out)

    def test_capture_cli_requires_guard(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as cm:
                fb.main(["capture", str(self._d / "hmp.sock"),
                         "--out-dir", str(self._d / "out"),
                         "--preset", "a6700-ui-osd:0x12340000"])
        self.assertIn("guest ~6 s", str(cm.exception.code))
        self.assertIn("--assume-guest-past-6s", str(cm.exception.code))


if __name__ == "__main__":
    unittest.main()
