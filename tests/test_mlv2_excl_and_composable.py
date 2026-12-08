"""Tests for MLV2 EXC1 mutual-exclusion groups and Cine422/BitrateBoost/DcvSoft composability."""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.research.pack_mod import fnv1a_32

REPO_ROOT = Path(__file__).resolve().parents[1]
MLV2_OUT = REPO_ROOT / "artifacts" / "tests" / "mlv2-excl-test"


class TestExclTrailerAndComposability(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("arm-linux-gnueabi-gcc") is None:
            raise unittest.SkipTest("arm-linux-gnueabi-gcc not installed")
        if not (MLV2_OUT / "core.bin").is_file():
            subprocess.run(
                ["bash", "tools/native_camera/mlv2/build_wsl.sh", str(MLV2_OUT)],
                cwd=REPO_ROOT,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    def test_pack_excl_group_trailer_and_core_auto_disable(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            src = td / "m.c"
            src.write_text(
                "#include <stdint.h>\n"
                "int m_on(void) { return 0; }\n"
                "int m_off(void) { return 0; }\n",
                encoding="utf-8",
            )
            obj = td / "m.o"
            elf = td / "m.elf"
            subprocess.run(
                [
                    "arm-linux-gnueabi-gcc",
                    "-mthumb",
                    "-mcpu=cortex-a5",
                    "-mfloat-abi=softfp",
                    "-Os",
                    "-ffreestanding",
                    "-nostdlib",
                    "-fpie",
                    "-c",
                    str(src),
                    "-o",
                    str(obj),
                ],
                cwd=REPO_ROOT,
                check=True,
            )
            subprocess.run(
                [
                    "arm-linux-gnueabi-ld",
                    "--build-id=none",
                    "-T",
                    "tools/native_camera/mlv2/mod_v2.ld",
                    str(obj),
                    "-o",
                    str(elf),
                ],
                cwd=REPO_ROOT,
                check=True,
            )
            mod_a = td / "ModA.mod"
            subprocess.run(
                [
                    "python3",
                    "-m",
                    "tools.research.pack_mod_v2",
                    "--elf",
                    str(elf),
                    "--name",
                    "Mod A",
                    "--on",
                    "m_on",
                    "--off",
                    "m_off",
                    "--excl-group",
                    "1",
                    "--out",
                    str(mod_a),
                ],
                cwd=REPO_ROOT,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            blob = mod_a.read_bytes()
            magic, ver, flags = struct.unpack_from("<III", blob, 0)
            self.assertEqual(magic, 0x444F4D53)
            self.assertEqual(ver, 2)
            self.assertTrue(flags & 128)
            excl_magic, grp, excl_fnv = struct.unpack_from("<IB3xI", blob, len(blob) - 12)
            self.assertEqual(excl_magic, 0x31435845)
            self.assertEqual(grp, 1)
            self.assertEqual(excl_fnv, fnv1a_32(blob[-12:-4]))

            # Test in MLV2 Unicorn harness: ModA (excl=1), ModB (excl=1), ModC (excl=0)
            import sys
            old_argv = sys.argv[:]
            try:
                sys.argv = [old_argv[0], str(MLV2_OUT)]
                import tools.native_camera.mlv2.test_mlv2_unicorn as mlv2_uni
            finally:
                sys.argv = old_argv

            mod_b = td / "ModB.mod"
            subprocess.run(
                [
                    "python3",
                    "-m",
                    "tools.research.pack_mod_v2",
                    "--elf",
                    str(elf),
                    "--name",
                    "Mod B",
                    "--on",
                    "m_on",
                    "--off",
                    "m_off",
                    "--excl-group",
                    "1",
                    "--out",
                    str(mod_b),
                ],
                cwd=REPO_ROOT,
                check=True,
                stdout=subprocess.DEVNULL,
            )
            mod_c = td / "ModC.mod"
            subprocess.run(
                [
                    "python3",
                    "-m",
                    "tools.research.pack_mod_v2",
                    "--elf",
                    str(elf),
                    "--name",
                    "Mod C",
                    "--on",
                    "m_on",
                    "--off",
                    "m_off",
                    "--out",
                    str(mod_c),
                ],
                cwd=REPO_ROOT,
                check=True,
                stdout=subprocess.DEVNULL,
            )

            core_bytes = (MLV2_OUT / "core.bin").read_bytes()
            cam = mlv2_uni.Camera({
                "/tmp_bt/mlv2/core.bin": core_bytes,
                "/tmp_bt/mods/ModA.mod": mod_a.read_bytes(),
                "/tmp_bt/mods/ModB.mod": mod_b.read_bytes(),
                "/tmp_bt/mods/ModC.mod": mod_c.read_bytes(),
            })

            texts = cam.open_menu()
            self.assertEqual(texts, ["Mod A", "OFF", "Mod B", "OFF", "Mod C", "OFF"])

            # Enable Mod A (idx 0) and Mod C (idx 2)
            cam.press(0)
            cam.press(2)
            texts = cam.open_menu()
            self.assertEqual(texts, ["Mod A", "ON", "Mod B", "OFF", "Mod C", "ON"])

            # Enable Mod B (idx 1, excl_group=1) -> Mod A must auto-disable, Mod C stays ON
            cam.press(1)
            texts = cam.open_menu()
            self.assertEqual(texts, ["Mod A", "OFF", "Mod B", "ON", "Mod C", "ON"])

            # Corrupt EXC1 FNV -> rejected at scan
            bad_b = bytearray(mod_b.read_bytes())
            bad_b[-1] ^= 0xFF
            cam2 = mlv2_uni.Camera({
                "/tmp_bt/mlv2/core.bin": core_bytes,
                "/tmp_bt/mods/Bad.mod": bytes(bad_b),
            })
            self.assertEqual(cam2.open_menu(), ["No mods found", ""])


def _make_ilce6400_synthetic_avcam() -> bytearray:
    """Synthetic ilce_6400_8257 av-cam.bin buffer for Cine422 + BitrateBoost composability tests."""
    from tests.test_bitrate_boost_mod import _synthetic_image

    base = bytearray(_synthetic_image())
    # Ensure buffer covers all av-cam.bin .bss pages (including NR_WORK_PA and CS_PTR_NR_PA)
    need = 0x01000000
    if len(base) < need:
        base.extend(b"\x00" * (need - len(base)))

    # Seed 4K rows 0..5 (rows 0, 1, 4 already seeded by _synthetic_image)
    k4_mn = (0x000F0003, 0x000C0003, 0x000F0003, 0x000C0003, 0x000C0003, 0x000C0003)
    k4_idr = (0x0800001E, 0x08000018, 0x0800001E, 0x08000018, 0x08000018, 0x08000018)
    for r in range(6):
        off = 0x03E24648 - 0x035C6000 + r * 0x64
        struct.pack_into("<II", base, off + 0x1C, k4_mn[r], k4_idr[r])
        base[off + 0x25 : off + 0x2B] = b"\x64\x33\x01\x00\x05\x07"
        ch_off = 0x03E28FE8 - 0x035C6000 + r * 0x28
        base[ch_off : ch_off + 6] = b"\x00\x01\x01\x03\x05\x07"

    # Seed HD rows 10..14 PROF6 + create_ch
    for k in range(5):
        off = 0x03E24648 - 0x035C6000 + (10 + k) * 0x64
        base[off + 0x25 : off + 0x2B] = (
            b"\x64\x2a\x01\x00\x05\x07" if k < 2 else b"\x64\x29\x01\x00\x05\x07"
        )
        ch_off = 0x03E29178 - 0x035C6000 + k * 0x28
        base[ch_off : ch_off + 6] = b"\x00\x01\x01\x03\x05\x07"

    # Seed HD1080_SITES[6] stock bytes so Cine422 sees 6K->1080p as inactive
    base[0x038F81BC - 0x035C6000 : 0x038F81BC - 0x035C6000 + 8] = bytes.fromhex("013b042b1ad8e64b")
    return base


class _SharedAvcamMachine:
    """Runs any ilce_6400_8257 SMOD v2 mod against a shared avcam bytearray + VFS."""

    def __init__(self, mod_blob: bytes, avcam: bytearray, files: dict[str, bytes] | None = None):
        import unicorn as uc
        from unicorn import arm_const as A
        from tests.test_cine422_mod import _RawSmodV2

        self.uc = uc
        self.A = A
        self.smod = _RawSmodV2(mod_blob)
        self.avcam = avcam
        self.bk_ram = bytearray(0x01000000)

        self.files: dict[str, bytes] = dict(files or {})
        self.mounts: dict[str, str] = {}
        self.fds: dict[int, dict] = {}
        self.next_fd = 3
        self.mmap_pages: dict[int, tuple[int, int]] = {}
        self.next_mmap = 0x50000000
        self.anon_next = 0x60000000
        self._inodes: dict[str, int] = {}

        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.mod_base = 0x40AB3000
        self.stop = 0x3F000000
        self.stack = 0x20000000
        mu.mem_map(self.mod_base, (len(self.smod.code) + self.smod.bss_size + 0x1FFF) & ~0xFFF)
        mu.mem_write(self.mod_base, self.smod.code)
        mu.mem_map(self.stop, 0x1000)
        mu.mem_map(self.stack - 0x4000, 0x8000)
        mu.hook_add(uc.UC_HOOK_INTR, self._on_intr)

    def _ino(self, key: str) -> int:
        if key not in self._inodes:
            self._inodes[key] = 1000 + len(self._inodes)
        return self._inodes[key]

    def _read_cstr(self, addr: int) -> str:
        out = bytearray()
        while True:
            b = self.mu.mem_read(addr, 1)[0]
            if b == 0:
                return out.decode("ascii", errors="replace")
            out.append(b)
            addr += 1

    def _phys_slice(self, pa: int) -> tuple[bytearray, int]:
        if 0x035C6000 <= pa < 0x035C6000 + len(self.avcam):
            return self.avcam, pa - 0x035C6000
        if 0x0C340000 <= pa < 0x0C340000 + len(self.bk_ram):
            return self.bk_ram, pa - 0x0C340000
        raise AssertionError(f"Unmapped physical page 0x{pa:08x}")

    def _on_intr(self, mu, intno: int, _user) -> None:
        if intno != 2:
            return
        A = self.A
        nr = mu.reg_read(A.UC_ARM_REG_R7)
        r0 = mu.reg_read(A.UC_ARM_REG_R0)
        r1 = mu.reg_read(A.UC_ARM_REG_R1)
        r2 = mu.reg_read(A.UC_ARM_REG_R2)
        r4 = mu.reg_read(A.UC_ARM_REG_R4)
        r5 = mu.reg_read(A.UC_ARM_REG_R5)

        if nr == 5:  # open
            path = self._read_cstr(r0)
            fd = self.next_fd
            self.next_fd += 1
            if path == "/dev/mem":
                self.fds[fd] = {"kind": "devmem"}
                mu.reg_write(A.UC_ARM_REG_R0, fd)
                return
            if r1 & 0x200:
                self.files[path] = b""
                self.fds[fd] = {"kind": "file", "path": path, "pos": 0}
                mu.reg_write(A.UC_ARM_REG_R0, fd)
                return
            if r1 & 0x400:
                self.files.setdefault(path, b"")
                self.fds[fd] = {"kind": "file", "path": path, "pos": len(self.files[path])}
                mu.reg_write(A.UC_ARM_REG_R0, fd)
                return
            real = self.mounts.get(path, path)
            if real not in self.files:
                mu.reg_write(A.UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)
                return
            self.fds[fd] = {"kind": "file", "path": real, "pos": 0}
            mu.reg_write(A.UC_ARM_REG_R0, fd)
        elif nr == 3:  # read
            info = self.fds[r0]
            data = self.files[info["path"]]
            pos = info["pos"]
            chunk = data[pos : pos + r2]
            if chunk:
                mu.mem_write(r1, chunk)
            info["pos"] = pos + len(chunk)
            mu.reg_write(A.UC_ARM_REG_R0, len(chunk))
        elif nr == 4:  # write
            info = self.fds[r0]
            chunk = bytes(mu.mem_read(r1, r2))
            self.files[info["path"]] += chunk
            mu.reg_write(A.UC_ARM_REG_R0, len(chunk))
        elif nr == 6:  # close
            self.fds.pop(r0, None)
            mu.reg_write(A.UC_ARM_REG_R0, 0)
        elif nr == 39:  # mkdir
            mu.reg_write(A.UC_ARM_REG_R0, 0)
        elif nr == 21:  # mount
            src = self._read_cstr(r0)
            dst = self._read_cstr(r1)
            self.mounts[dst] = src
            mu.reg_write(A.UC_ARM_REG_R0, 0)
        elif nr == 52:  # umount2
            dst = self._read_cstr(r0)
            self.mounts.pop(dst, None)
            mu.reg_write(A.UC_ARM_REG_R0, 0)
        elif nr == 195:  # stat64
            path = self._read_cstr(r0)
            real = self.mounts.get(path, path)
            if real not in self.files:
                mu.reg_write(A.UC_ARM_REG_R0, (-2) & 0xFFFFFFFF)
                return
            ino = self._ino(real)
            buf = bytearray(104)
            struct.pack_into("<Q", buf, 0, 1)
            struct.pack_into("<IIII", buf, 12, ino, 0o100644, 1, 0)
            struct.pack_into("<q", buf, 48, len(self.files[real]))
            struct.pack_into("<Q", buf, 96, ino)
            mu.mem_write(r1, bytes(buf))
            mu.reg_write(A.UC_ARM_REG_R0, 0)
        elif nr == 192:  # mmap2
            if r4 == 0xFFFFFFFF:
                va = self.anon_next
                sz = (r1 + 0xFFF) & ~0xFFF
                self.anon_next += sz
                mu.mem_map(va, sz)
                self.mmap_pages[va] = (0, sz)
                mu.reg_write(A.UC_ARM_REG_R0, va)
                return
            pa = r5 << 12
            buf, off = self._phys_slice(pa)
            va = self.next_mmap
            self.next_mmap += 0x1000
            mu.mem_map(va, 0x1000)
            mu.mem_write(va, bytes(buf[off : off + 0x1000]))
            self.mmap_pages[va] = (pa, r2)
            mu.reg_write(A.UC_ARM_REG_R0, va)
        elif nr == 91:  # munmap
            info = self.mmap_pages.pop(r0, None)
            if info and info[0] != 0 and (info[1] & 2):
                pa, _ = info
                buf, off = self._phys_slice(pa)
                buf[off : off + 0x1000] = bytes(mu.mem_read(r0, 0x1000))
            mu.mem_unmap(r0, (r1 + 0xFFF) & ~0xFFF if r1 else 0x1000)
            mu.reg_write(A.UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unhandled syscall {nr}")

    def call(self, off: int, r0: int = 0) -> int:
        A = self.A
        self.mu.reg_write(A.UC_ARM_REG_R0, r0)
        self.mu.reg_write(A.UC_ARM_REG_SP, self.stack)
        self.mu.reg_write(A.UC_ARM_REG_LR, self.stop | 1)
        self.mu.emu_start((self.mod_base + off) | 1, self.stop)
        return self.mu.reg_read(A.UC_ARM_REG_R0)


class TestCine422BitrateBoostAndDcv(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("arm-linux-gnueabi-gcc") is None:
            raise unittest.SkipTest("arm-linux-gnueabi-gcc not installed")
        cls.cine_dir = REPO_ROOT / "artifacts" / "tests" / "cine422-8257-comp"
        cls.bb_dir = REPO_ROOT / "artifacts" / "tests" / "bb-comp"
        if not (cls.cine_dir / "Cine422.mod").is_file():
            subprocess.run(
                ["bash", "mods/cine422/build_wsl.sh", str(cls.cine_dir), "-DTARGET_ILCE6400_8257=1"],
                cwd=REPO_ROOT,
                check=True,
                stdout=subprocess.DEVNULL,
            )
        if not (cls.bb_dir / "BitrateBoost.mod").is_file():
            subprocess.run(
                ["bash", "mods/bitrate_boost/build_wsl.sh", str(cls.bb_dir)],
                cwd=REPO_ROOT,
                check=True,
                stdout=subprocess.DEVNULL,
            )
        cls.cine_blob = (cls.cine_dir / "Cine422.mod").read_bytes()
        cls.bb_blob = (cls.bb_dir / "BitrateBoost.mod").read_bytes()

    def test_cine422_and_bitrate_boost_composable_both_orders(self):
        stock = bytes(_make_ilce6400_synthetic_avcam())

        # Order A: BitrateBoost ON -> Cine422 ON -> BitrateBoost OFF -> Cine422 OFF
        avcam = bytearray(stock)
        bb = _SharedAvcamMachine(self.bb_blob, avcam)
        cine = _SharedAvcamMachine(self.cine_blob, avcam)

        self.assertEqual(bb.call(bb.smod.on_off, 1), 0)
        self.assertEqual(cine.call(cine.smod.on_off, 1), 0)
        self.assertIn("st=ok", cine.files["/tmp_bt/mods/cine422.log"].decode("ascii"))
        # Both applied: BitrateBoost raised HD row 10 bitrate & 8 slices, Cine422 set 10-bit 4:2:2
        row10 = 0x03E24648 - 0x035C6000 + 10 * 0x64
        self.assertEqual(avcam[row10 + 0x25], 0x7A)
        self.assertEqual(avcam[row10 + 0x26], 0x33)
        self.assertEqual(struct.unpack_from("<I", avcam, row10 + 0x38)[0], 0x00172068)

        self.assertEqual(bb.call(bb.smod.off_off, 0), 0)
        self.assertEqual(cine.call(cine.smod.off_off, 0), 0)
        self.assertEqual(bytes(avcam), stock)

        # Order B: Cine422 ON -> BitrateBoost ON -> Cine422 OFF -> BitrateBoost OFF
        avcam2 = bytearray(stock)
        cine2 = _SharedAvcamMachine(self.cine_blob, avcam2)
        bb2 = _SharedAvcamMachine(self.bb_blob, avcam2)

        self.assertEqual(cine2.call(cine2.smod.on_off, 1), 0)
        self.assertEqual(bb2.call(bb2.smod.on_off, 1), 0)
        self.assertEqual(cine2.call(cine2.smod.off_off, 0), 0)
        self.assertEqual(bb2.call(bb2.smod.off_off, 0), 0)
        self.assertEqual(bytes(avcam2), stock)

    def test_cine422_dcv_own_mount_preserves_foreign_bind_mount(self):
        avcam = _make_ilce6400_synthetic_avcam()
        corr_mov = b"\x02" * 10724 + bytes.fromhex("8c38c26a")
        corr_4k = b"\x00" * 10724 + bytes.fromhex("fcf69dd3")
        corr_bay = b"\x00" * 18284 + bytes.fromhex("8e3a83e3")
        files = {
            "/usr/sabin/dcv_psf_table_movie.bin": b"stock0",
            "/usr/sabin/dcv_psf_table_movie_4k.bin": b"stock1",
            "/usr/sabin/dcv_psf_table_movie_bayer.bin": b"stock2",
            "/tmp_bt/mods/dcv_soft_movie.bin": corr_mov,
            "/tmp_bt/mods/dcv_soft_movie_4k.bin": corr_4k,
            "/tmp_bt/mods/dcv_soft_movie_bayer.bin": corr_bay,
            "/tmp_bt/mods/cine422/dcv_psf_table_movie.bin": corr_mov,
            "/tmp_bt/mods/cine422/dcv_psf_table_movie_4k.bin": corr_4k,
            "/tmp_bt/mods/cine422/dcv_psf_table_movie_bayer.bin": corr_bay,
        }
        cine = _SharedAvcamMachine(self.cine_blob, avcam, files)
        # DcvSoft's bind-mounts are active
        cine.mounts["/usr/sabin/dcv_psf_table_movie.bin"] = "/tmp_bt/mods/dcv_soft_movie.bin"
        cine.mounts["/usr/sabin/dcv_psf_table_movie_4k.bin"] = "/tmp_bt/mods/dcv_soft_movie_4k.bin"
        cine.mounts["/usr/sabin/dcv_psf_table_movie_bayer.bin"] = "/tmp_bt/mods/dcv_soft_movie_bayer.bin"

        # Cine422 OFF must NOT unmount DcvSoft's foreign bind-mounts
        self.assertEqual(cine.call(cine.smod.off_off, 0), 0)
        self.assertEqual(len(cine.mounts), 3)

        # When Cine422 owns the mount, Cine422 OFF MUST unmount it
        cine.mounts["/usr/sabin/dcv_psf_table_movie.bin"] = "/tmp_bt/mods/cine422/dcv_psf_table_movie.bin"
        cine.mounts["/usr/sabin/dcv_psf_table_movie_4k.bin"] = "/tmp_bt/mods/cine422/dcv_psf_table_movie_4k.bin"
        cine.mounts["/usr/sabin/dcv_psf_table_movie_bayer.bin"] = "/tmp_bt/mods/cine422/dcv_psf_table_movie_bayer.bin"
        self.assertEqual(cine.call(cine.smod.off_off, 0), 0)
        self.assertEqual(cine.mounts, {})


if __name__ == "__main__":
    unittest.main()
