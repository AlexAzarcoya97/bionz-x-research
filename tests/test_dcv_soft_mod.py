"""Cortex-A5 Thumb Unicorn tests for DcvSoft.mod (ILCE-6400 FW 2.00 public updater, 8.2.5.7).

The mod's own ARM code runs in Unicorn against a small virtual Linux (open/read/write/close, mkdir,
mount MS_BIND, umount2, anonymous mmap2) whose /usr/sabin holds the retail movie dcv_psf tables.

Covers:
1. SMOD v2 packaging of ``mods/ilce_6400_8257/DcvSoft.mod`` (plain ON/OFF, no hooks, no submenu).
2. Always: unknown table content and missing files are left alone (nothing written, nothing mounted);
   no /dev/mem access and no file outside /tmp_bt is ever opened for writing.
3. Retail tables (skipped unless ``firmware/extracted_a6400/.../nflasha15_unpacked/sabin`` is staged):
   ON writes three tmpfs files byte-identical to the host generator
   (``tools.research.dcv_psf_table.build(stock, 1, 2)``) and bind-mounts them over the three
   /usr/sabin paths; the visible content is the corrected table; ON twice is idempotent; OFF detaches
   all three and the stock bytes are visible again; OFF after a lost BSS state still restores.
4. The corrected tables keep the layout: header bytes unchanged, every 9x9 zone mirror-symmetric,
   zone sums = round(stock sum / 2), all 63 zones identical (stock zones are identical).
5. Mutation: a package rebuilt with GAIN 3/5 (expected hashes no longer match) must not mount
   anything (skipped unless ``arm-linux-gnueabi-gcc`` is available).
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

from project_paths import PROJECT_ROOT
from src.a6400.mod_manager.smod import parse_smod
from tools.research import dcv_psf_table as T

MOD_PATH = PROJECT_ROOT / "mods/ilce_6400_8257/DcvSoft.mod"
MOD_SHA = "ac736c0454ed57fd0ea1c41a5d8176d2efdf0620ad43bd77cf163ea0cc9ed50f"
BUILD_SCRIPT = PROJECT_ROOT / "mods/dcv_soft/build_wsl.sh"
SABIN = PROJECT_ROOT / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/sabin"
NAMES = ("dcv_psf_table_movie.bin", "dcv_psf_table_movie_4k.bin", "dcv_psf_table_movie_bayer.bin")
STOCK_SHA = {
    "dcv_psf_table_movie.bin": "1e7f6bb2842bc828143473ae4f9e39e3ceaa407bb1e003215d237014b82d2004",
    "dcv_psf_table_movie_4k.bin": "4e0d8847b9f721d281c9d92080b1c49662eb85867b53f38d6a7d5e9a69d470a0",
    "dcv_psf_table_movie_bayer.bin": "8fdc685767baecbf42049fbf990fbe0b65773ea05f47ece1a9f936b4c04d7cb4",
}
LOG = "/tmp_bt/mods/dcv_soft.log"

MOD_BASE = 0x40AB3000
ANON = 0x50000000
STOP = 0x3F000000
STACK = 0x20000000


def _mod_parts(blob: bytes):
    magic, ver, flags, _name, code_sz, _fnv, bss, on_off, off_off, hooks = struct.unpack_from(
        "<III32s6I", blob, 0
    )
    assert magic == 0x444F4D53 and ver == 2 and hooks == 0
    return blob[68 : 68 + code_sz], bss, on_off, off_off, flags


def _stock_tables() -> dict[str, bytes] | None:
    if not SABIN.is_dir():
        return None
    out = {}
    for n in NAMES:
        b = (SABIN / n).read_bytes()
        if hashlib.sha256(b).hexdigest() != STOCK_SHA[n]:
            raise AssertionError(f"staged {n} is not the 8.2.5.7 retail table")
        out[n] = b
    return out


class Machine:
    """Unicorn + a tiny VFS: files dict, bind-mount table (dst -> src), fd table."""

    def __init__(self, mod_blob: bytes, files: dict[str, bytes]):
        self.code, self.bss, self.on_off, self.off_off, _ = _mod_parts(mod_blob)
        self.files = dict(files)
        self.mounts: dict[str, str] = {}
        self.fds: dict[int, list] = {}
        self.next_fd = 3
        self.opened_for_write: list[str] = []
        self.syscalls: list[int] = []
        self.anon_next = ANON
        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        mu.mem_map(MOD_BASE, (len(self.code) + self.bss + 0x1FFF) & ~0xFFF)
        mu.mem_write(MOD_BASE, self.code)
        mu.mem_map(STOP, 0x1000)
        mu.mem_map(STACK, 0x100000)
        mu.hook_add(uc.UC_HOOK_INTR, self._svc)

    def resolve(self, path: str) -> str:
        return self.mounts.get(path, path)

    def visible(self, path: str) -> bytes | None:
        return self.files.get(self.resolve(path))

    def _str(self, va: int) -> str:
        return bytes(self.mu.mem_read(va, 128)).split(b"\0")[0].decode()

    def _svc(self, mu, _intno, _ud):
        nr = mu.reg_read(A.UC_ARM_REG_R7)
        a = [mu.reg_read(r) for r in (A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2,
                                      A.UC_ARM_REG_R3, A.UC_ARM_REG_R4, A.UC_ARM_REG_R5)]
        self.syscalls.append(nr)
        ret = 0
        if nr == 5:  # open
            path = self._str(a[0])
            if path == "/dev/mem":
                raise AssertionError("DcvSoft must not open /dev/mem")
            flags = a[1]
            real = self.resolve(path)
            if flags & 3:
                if not path.startswith("/tmp_bt/mods/"):
                    raise AssertionError(f"write-open outside /tmp_bt/mods: {path}")
                self.opened_for_write.append(path)
                if flags & 0o1000 or real not in self.files:
                    self.files[real] = b""
                ret = self.next_fd
                self.fds[ret] = [real, len(self.files[real]) if flags & 0o2000 else 0]
                self.next_fd += 1
            elif real in self.files:
                ret = self.next_fd
                self.fds[ret] = [real, 0]
                self.next_fd += 1
            else:
                ret = -2
        elif nr == 3:  # read
            f = self.fds[a[0]]
            data = self.files[f[0]][f[1] : f[1] + a[2]]
            mu.mem_write(a[1], data)
            f[1] += len(data)
            ret = len(data)
        elif nr == 4:  # write
            f = self.fds[a[0]]
            data = bytes(mu.mem_read(a[1], a[2]))
            cur = self.files[f[0]]
            self.files[f[0]] = cur[: f[1]] + data + cur[f[1] + len(data) :]
            f[1] += len(data)
            ret = len(data)
        elif nr == 6:
            self.fds.pop(a[0], None)
        elif nr == 39:  # mkdir
            ret = 0
        elif nr == 21:  # mount
            src, dst, flags = self._str(a[0]), self._str(a[1]), a[3]
            assert flags == 4096, "only MS_BIND expected"
            if src not in self.files or dst not in self.files:
                ret = -2
            else:
                self.mounts[dst] = src
        elif nr == 52:  # umount2
            dst = self._str(a[0])
            assert a[1] == 2
            ret = 0 if self.mounts.pop(dst, None) else -22
        elif nr == 192:  # mmap2 anonymous only
            assert a[3] == 0x22 and (a[4] & 0xFFFFFFFF) == 0xFFFFFFFF, "only anonymous mmap expected"
            size = (a[1] + 0xFFF) & ~0xFFF
            va = self.anon_next
            mu.mem_map(va, size)
            self.anon_next += size + 0x1000
            ret = va
        elif nr == 91:
            mu.mem_unmap(a[0], (a[1] + 0xFFF) & ~0xFFF)
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(A.UC_ARM_REG_R0, ret & 0xFFFFFFFF)

    def _call(self, off: int) -> str:
        before = len(self.files.get(LOG, b""))
        mu = self.mu
        mu.reg_write(A.UC_ARM_REG_R0, 1)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start((MOD_BASE + off) | 1, STOP, count=60_000_000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        return self.files.get(LOG, b"")[before:].decode()

    def on(self) -> str:
        return self._call(self.on_off)

    def off(self) -> str:
        return self._call(self.off_off)

    def reset_bss(self) -> None:
        self.mu.mem_write(MOD_BASE + len(self.code), bytes(16))


def _fs(tables: dict[str, bytes]) -> dict[str, bytes]:
    return {f"/usr/sabin/{n}": b for n, b in tables.items()}


class TestDcvSoftPackaging(unittest.TestCase):
    def test_smod_header(self) -> None:
        blob = MOD_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), MOD_SHA)
        info = parse_smod(blob, MOD_PATH.name).to_dict()
        self.assertEqual((info["version"], info["name"], info["hook_count"]), (2, "DCV Soft 50%", 0))
        self.assertFalse(info["has_reloc"])
        code, bss, on_off, off_off, flags = _mod_parts(blob)
        self.assertEqual(bss, 16)
        self.assertFalse(flags & 0x20)
        self.assertTrue(on_off & 1 and off_off & 1)


class TestDcvSoftAlways(unittest.TestCase):
    def test_unknown_tables_are_left_alone(self) -> None:
        junk = {n: bytes([i & 0xFF for i in range(18288 if "bayer" in n else 10728)]) for n in NAMES}
        m = Machine(MOD_PATH.read_bytes(), _fs(junk))
        log = m.on()
        self.assertIn("mov=x 4k=x bay=x", log, log)
        self.assertEqual(m.mounts, {})
        self.assertEqual(set(m.opened_for_write), {LOG})
        self.assertIn("mov=x 4k=x bay=x", m.off())

    def test_missing_files(self) -> None:
        m = Machine(MOD_PATH.read_bytes(), {})
        self.assertIn("mov=r 4k=r bay=r", m.on())
        self.assertEqual(m.mounts, {})

    def test_wrong_size_is_refused(self) -> None:
        m = Machine(MOD_PATH.read_bytes(), {f"/usr/sabin/{n}": b"\0" * 100 for n in NAMES})
        self.assertIn("mov=r 4k=r bay=r", m.on())
        self.assertEqual(m.mounts, {})


class TestDcvSoftRetail(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tables = _stock_tables()
        if tables is None:
            raise unittest.SkipTest("retail /usr/sabin tables not staged under firmware/extracted_a6400")
        cls.stock = tables
        cls.blob = MOD_PATH.read_bytes()

    def test_on_mounts_host_generator_output_and_off_restores(self) -> None:
        m = Machine(self.blob, _fs(self.stock))
        log = m.on()
        self.assertIn("DCV_ON  g=1/2 mov=m 4k=m bay=m", log, log)
        for n in NAMES:
            want = T.build(self.stock[n], 1, 2)
            self.assertEqual(m.files[f"/tmp_bt/mods/dcv_soft/{n}"], want, n)
            self.assertEqual(m.visible(f"/usr/sabin/{n}"), want, n)
            self.assertEqual(m.files[f"/usr/sabin/{n}"], self.stock[n], "stock file itself never written")
        self.assertIn("mov=a 4k=a bay=a", m.on())
        self.assertEqual(len(m.mounts), 3)
        self.assertIn("DCV_OFF g=1/2 mov=u 4k=u bay=u", m.off())
        self.assertEqual(m.mounts, {})
        for n in NAMES:
            self.assertEqual(m.visible(f"/usr/sabin/{n}"), self.stock[n])
        self.assertIn("mov=s 4k=s bay=s", m.off())

    def test_off_after_lost_state_still_restores(self) -> None:
        m = Machine(self.blob, _fs(self.stock))
        m.on()
        m.reset_bss()
        self.assertIn("mov=u 4k=u bay=u", m.off())
        self.assertEqual(m.mounts, {})

    def test_one_foreign_table_does_not_block_the_others(self) -> None:
        tables = dict(self.stock)
        tables["dcv_psf_table_movie_4k.bin"] = T.build(self.stock["dcv_psf_table_movie_4k.bin"], 3, 4)
        m = Machine(self.blob, _fs(tables))
        self.assertIn("mov=m 4k=x bay=m", m.on())
        self.assertNotIn("/usr/sabin/dcv_psf_table_movie_4k.bin", m.mounts)

    def test_no_dev_mem_no_writes_outside_tmp(self) -> None:
        m = Machine(self.blob, _fs(self.stock))
        m.on()
        m.off()
        self.assertTrue(all(p.startswith("/tmp_bt/mods/") for p in m.opened_for_write))
        self.assertLessEqual(set(m.syscalls), {3, 4, 5, 6, 21, 39, 52, 91, 192})


class TestDcvTableGenerator(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        tables = _stock_tables()
        if tables is None:
            raise unittest.SkipTest("retail /usr/sabin tables not staged")
        cls.stock = tables

    def test_layout_preserved_and_sums_scaled(self) -> None:
        for n, b in self.stock.items():
            out = T.build(b, 1, 2)
            self.assertEqual(out[: T.DATA], b[: T.DATA])
            for (off, cnt, c), r_in, r_out in zip(T.layout(b), T.records(b), T.records(out)):
                self.assertEqual(sum(r_out), T.rnd_ratio(sum(r_in), 1, 2))
                self.assertTrue(all(r_out[i] == 0 for i, v in enumerate(r_in) if v == 0 and i != c))
            h = T.health(out)
            if cnt == 84:
                self.assertEqual(h["asymmetric_zones"], 0)
                self.assertTrue(h["identical_zones"])
            else:
                self.assertEqual(h["identical_zones_per_group"], [True, True, True])

    def test_identity_and_zero_gain(self) -> None:
        for b in self.stock.values():
            self.assertEqual(T.build(b, 1, 1), b)
            self.assertTrue(all(not any(r) for r in T.records(T.build(b, 0, 1))))


class TestDcvSoftMutation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("arm-linux-gnueabi-gcc") is None or shutil.which("bash") is None:
            raise unittest.SkipTest("arm-linux-gnueabi-gcc not available")
        tables = _stock_tables()
        if tables is None:
            raise unittest.SkipTest("retail /usr/sabin tables not staged")
        cls.stock = tables
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name) / "g35"
        subprocess.run(["bash", str(BUILD_SCRIPT), str(out), "-DGAIN_NUM=3", "-DGAIN_DEN=5"],
                       cwd=PROJECT_ROOT, check=True, capture_output=True)
        cls.blob = (out / "DcvSoft.mod").read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_gain_mismatch_mounts_nothing(self) -> None:
        self.assertNotEqual(hashlib.sha256(self.blob).hexdigest(), MOD_SHA)
        m = Machine(self.blob, _fs(self.stock))
        self.assertIn("mov=v 4k=v bay=v", m.on())
        self.assertEqual(m.mounts, {})


if __name__ == "__main__":
    unittest.main()
