"""Unicorn REA verification for ILCE-6100 FW 1.00 video mods against real firmware.

Tests:
1. Sony av-cam.bin (PA 0x035C6000, sha256 58b2118d...) tables & ARM32 encoder code paths:
   - config_start_param_avc (PA 0x03E36C50, rows 0..14)
   - create_ch (4K PA 0x03E3B5F0 rows 0..5, HD PA 0x03E3B780 rows 0..4)
   - Sony lookup (0x639D78DC) and marshaller (0x639D6D20) executed in Unicorn
   - /usr/sabin/dcv_psf_table_movie*.bin stock sizes and FNV-1a 32 hashes
2. mods/ilce_6100/BitrateBoost.mod:
   - SMOD v2 + SMNU header, submenu combinations (HD 100M/50M, 4K 100/150/200/240M, slices 4/8, GOP)
   - Sony lookup + marshaller reading patched rows cleanly
   - 100% stock restoration on OFF, fail-closed guards on wrong ORIL/row/open
3. mods/ilce_6100/Cine422.mod:
   - SMOD v2 + SMNU header, modes 0..3 (10b 420, 10b 422 All-I, 8b 422, Stock), 4K tiers, GOP, DCV Soft 50%
   - Sony lookup + marshaller reading patched 10-bit/4:2:2/All-I/200M rows cleanly
   - 100% av-cam.bin & /usr/sabin/ restoration on OFF, fail-closed guards
4. mods/ilce_6100/DcvSoft.mod:
   - SMOD v2 header, 50% kernel scaling + FNV-1a verification + bind-mounts
   - Idempotency, 100% stock restoration on OFF, foreign-mount & symlink fail-closed guards
"""
from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

from project_paths import PROJECT_ROOT
from src.a6400.mod_manager.smod import fnv1a_32, parse_smod

DUMP_DIR = PROJECT_ROOT / "artifacts/a6100-dump"
AVCAM_PATH = DUMP_DIR / "av-cam.bin"
SABIN_DIR = DUMP_DIR / "rootfs/sabin"
AVCAM_SHA_PREFIX = "58b2118db858f3eb"

MOD_BB_PATH = PROJECT_ROOT / "mods/ilce_6100/BitrateBoost.mod"
MOD_CINE_PATH = PROJECT_ROOT / "mods/ilce_6100/Cine422.mod"
MOD_DCV_PATH = PROJECT_ROOT / "mods/ilce_6100/DcvSoft.mod"

AVCAM_PA = 0x035C6000
VA2PA = 0x60000000
AVCAM_VA = AVCAM_PA + VA2PA  # 0x635C6000

BB_ROW_BASE_PA = 0x03E36C50
BB_ROW_STRIDE = 0x64
CINE_CH_4K_BASE_PA = 0x03E3B5F0
CINE_CH_HD_BASE_PA = 0x03E3B780
CINE_CH_STRIDE = 0x28

# Sony av-cam.bin (ILCE-6100 FW 1.00) encoder functions
SONY_AVC_LOOKUP_VA = 0x639D78DC
SONY_AVC_MARSHAL_VA = 0x639D6D20
SONY_LOG_STUB1_VA = 0x639E2B4C
SONY_LOG_STUB2_VA = 0x63D6C808

MOD_BASE = 0x40AB3000
STOP_VA = 0x3F000000
STACK_VA = 0x20000000
ANON_BASE_VA = 0x50000000
CTX_VA = 0x22000000
PARAM_VA = 0x22010000
MSG_VA = 0x22020000

SABIN_FILES = {
    "/usr/sabin/dcv_psf_table_movie.bin": (10728, 0xC895F1E0, 0x6D9BAA01),
    "/usr/sabin/dcv_psf_table_movie_4k.bin": (10728, 0xF7A5DE6E, 0x3C2F6E07),
    "/usr/sabin/dcv_psf_table_movie_bayer.bin": (18288, 0x3075F916, 0x4ED6A75F),
}

_CACHE: dict[str, object] = {}


def _load_dump() -> tuple[bytes, dict[str, bytes]]:
    if "data" not in _CACHE:
        if not AVCAM_PATH.is_file() or not SABIN_DIR.is_dir():
            raise unittest.SkipTest("ILCE-6100 FW 1.00 dump not staged under artifacts/a6100-dump/")
        avcam = AVCAM_PATH.read_bytes()
        if not hashlib.sha256(avcam).hexdigest().startswith(AVCAM_SHA_PREFIX):
            raise AssertionError("staged av-cam.bin does not match ILCE-6100 FW 1.00")
        sabin: dict[str, bytes] = {}
        for vpath in SABIN_FILES:
            p = SABIN_DIR / Path(vpath).name
            if not p.is_file():
                raise unittest.SkipTest(f"Missing {p}")
            sabin[vpath] = p.read_bytes()
        _CACHE["data"] = (avcam, sabin)
    return _CACHE["data"]  # type: ignore[return-value]


def _mod_parts(blob: bytes) -> tuple[bytes, int, int, int, int]:
    magic, ver, flags, _name, code_sz, _fnv, bss_sz, on_off, off_off, hooks = struct.unpack_from(
        "<III32s6I", blob, 0
    )
    assert magic == 0x444F4D53 and ver == 2 and hooks == 0
    return blob[68 : 68 + code_sz], bss_sz, on_off, off_off, flags


class _VfsNode:
    def __init__(self, data: bytes = b"", mode: int = 0o100644, ino: int = 1, dev: int = 1):
        self.data = bytearray(data)
        self.mode = mode
        self.ino = ino
        self.dev = dev


class A6100VideoMachine:
    """Unicorn ARM/Thumb harness with /dev/mem + VFS/bind-mount syscall emulation."""

    def __init__(self, mod_blob: bytes | None, avcam: bytes, sabin: dict[str, bytes]):
        self.avcam_len = len(avcam)
        self.img_size = (len(avcam) + 0xFFF) & ~0xFFF
        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)

        mu.mem_map(AVCAM_VA, self.img_size)
        mu.mem_write(AVCAM_VA, avcam)
        mu.mem_map(STOP_VA, 0x1000)
        mu.mem_map(STACK_VA, 0x100000)
        mu.mem_map(CTX_VA, 0x30000)

        self.code = b""
        self.bss_size = 0
        self.on_off = 0
        self.off_off = 0
        if mod_blob is not None:
            self.code, self.bss_size, self.on_off, self.off_off, _ = _mod_parts(mod_blob)
            mod_map_sz = (len(self.code) + self.bss_size + 0x1FFF) & ~0xFFF
            mu.mem_map(MOD_BASE, mod_map_sz)
            mu.mem_write(MOD_BASE, self.code)

        self.anon_next = ANON_BASE_VA
        self.anon_maps: dict[int, int] = {}

        self.next_ino = 100
        self.vfs: dict[str, _VfsNode] = {
            "/tmp_bt": _VfsNode(mode=0o040755, ino=10, dev=2),
            "/tmp_bt/mods": _VfsNode(mode=0o040755, ino=11, dev=2),
            "/usr": _VfsNode(mode=0o040755, ino=12, dev=1),
            "/usr/sabin": _VfsNode(mode=0o040755, ino=13, dev=1),
        }
        for path, data in sabin.items():
            self.next_ino += 1
            self.vfs[path] = _VfsNode(data=data, mode=0o100644, ino=self.next_ino, dev=1)

        self.mounts: dict[str, str] = {}  # dst -> src
        self.fds: dict[int, tuple[str, int, int]] = {}  # fd -> (path, pos, flags)
        self.next_fd = 3
        self.deny_open: set[str] = set()
        self.logs: dict[str, bytes] = {}
        mu.hook_add(uc.UC_HOOK_INTR, self._svc)

    def _resolve(self, path: str) -> str:
        return self.mounts.get(path, path)

    def _read_cstr(self, addr: int) -> str:
        raw = bytes(self.mu.mem_read(addr, 128))
        return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")

    def _pack_stat64(self, node: _VfsNode) -> bytes:
        buf = bytearray(104)
        struct.pack_into("<Q", buf, 0, node.dev)
        struct.pack_into("<I", buf, 16, node.mode)
        struct.pack_into("<Q", buf, 48, len(node.data))
        struct.pack_into("<Q", buf, 96, node.ino)
        return bytes(buf)

    def _svc(self, mu: uc.Uc, _intno: int, _ud: object) -> None:
        nr = mu.reg_read(A.UC_ARM_REG_R7)
        a = [
            mu.reg_read(r)
            for r in (
                A.UC_ARM_REG_R0,
                A.UC_ARM_REG_R1,
                A.UC_ARM_REG_R2,
                A.UC_ARM_REG_R3,
                A.UC_ARM_REG_R4,
                A.UC_ARM_REG_R5,
            )
        ]
        ret = 0
        if nr == 5:  # open
            path = self._read_cstr(a[0])
            flags = a[1]
            if path in self.deny_open:
                ret = -13
            elif path == "/dev/mem" or path.endswith(".log"):
                fd = self.next_fd
                self.next_fd += 1
                self.fds[fd] = (path, 0, flags)
                ret = fd
            else:
                rpath = self._resolve(path)
                node = self.vfs.get(rpath)
                o_creat = 0o100
                o_trunc = 0o1000
                o_nofollow = 0o100000
                if node is not None and (node.mode & 0o170000) == 0o120000 and (flags & o_nofollow):
                    ret = -40  # ELOOP
                elif node is None:
                    if flags & o_creat:
                        parent = str(Path(rpath).parent)
                        if parent not in self.vfs or (self.vfs[parent].mode & 0o170000) != 0o040000:
                            ret = -2
                        else:
                            self.next_ino += 1
                            self.vfs[rpath] = _VfsNode(mode=0o100644, ino=self.next_ino, dev=2)
                            fd = self.next_fd
                            self.next_fd += 1
                            self.fds[fd] = (rpath, 0, flags)
                            ret = fd
                    else:
                        ret = -2
                else:
                    if flags & o_trunc:
                        node.data.clear()
                    fd = self.next_fd
                    self.next_fd += 1
                    self.fds[fd] = (rpath, 0, flags)
                    ret = fd
        elif nr == 3:  # read
            fd, buf, count = a[0], a[1], a[2]
            info = self.fds.get(fd)
            if info is None:
                ret = -9
            else:
                path, pos, flags = info
                node = self.vfs.get(path)
                if node is None:
                    ret = -9
                else:
                    chunk = bytes(node.data[pos : pos + count])
                    if chunk:
                        mu.mem_write(buf, chunk)
                    self.fds[fd] = (path, pos + len(chunk), flags)
                    ret = len(chunk)
        elif nr == 4:  # write
            fd, buf, count = a[0], a[1], a[2]
            info = self.fds.get(fd)
            if info is None:
                ret = -9
            else:
                path, pos, flags = info
                data = bytes(mu.mem_read(buf, count))
                if path.endswith(".log"):
                    self.logs[path] = self.logs.get(path, b"") + data
                    ret = count
                else:
                    node = self.vfs.get(path)
                    if node is None:
                        ret = -9
                    else:
                        node.data[pos : pos + len(data)] = data
                        self.fds[fd] = (path, pos + len(data), flags)
                        ret = len(data)
        elif nr == 6:  # close
            self.fds.pop(a[0], None)
            ret = 0
        elif nr == 39:  # mkdir
            path = self._read_cstr(a[0])
            if path in self.vfs:
                ret = -17  # EEXIST
            else:
                self.next_ino += 1
                self.vfs[path] = _VfsNode(mode=0o040755, ino=self.next_ino, dev=2)
                ret = 0
        elif nr == 21:  # mount
            src = self._read_cstr(a[0])
            dst = self._read_cstr(a[1])
            flags = a[3]
            if (flags & 4096) and src in self.vfs and dst in self.vfs:
                self.mounts[dst] = src
                ret = 0
            else:
                ret = -22
        elif nr == 52:  # umount2
            dst = self._read_cstr(a[0])
            if dst in self.mounts:
                self.mounts.pop(dst)
                ret = 0
            else:
                ret = -22
        elif nr == 192:  # mmap2
            length, _prot, flags, fd, pgoffset = a[1], a[2], a[3], a[4], a[5]
            if flags & 0x20:  # MAP_ANONYMOUS
                va = self.anon_next
                sz = (length + 0xFFF) & ~0xFFF
                mu.mem_map(va, sz)
                self.anon_maps[va] = sz
                self.anon_next += sz + 0x1000
                ret = va
            else:
                info = self.fds.get(fd)
                if info is None or info[0] != "/dev/mem":
                    ret = -9
                else:
                    va = (pgoffset << 12) + VA2PA
                    ret = va if AVCAM_VA <= va < AVCAM_VA + self.img_size else -22
        elif nr == 91:  # munmap
            va = a[0]
            if va in self.anon_maps:
                sz = self.anon_maps.pop(va)
                mu.mem_unmap(va, sz)
            ret = 0
        elif nr in (195, 196):  # stat64 / lstat64
            path = self._read_cstr(a[0])
            rpath = self._resolve(path) if nr == 195 else path
            node = self.vfs.get(rpath)
            if node is None:
                ret = -2
            else:
                mu.mem_write(a[1], self._pack_stat64(node))
                ret = 0
        elif nr == 197:  # fstat64
            info = self.fds.get(a[0])
            node = self.vfs.get(info[0]) if info else None
            if node is None:
                ret = -9
            else:
                mu.mem_write(a[1], self._pack_stat64(node))
                ret = 0
        else:
            raise AssertionError(f"Unexpected syscall {nr}")
        mu.reg_write(A.UC_ARM_REG_R0, ret & 0xFFFFFFFF)

    def set_cfg(self, cfg: list[int]) -> None:
        self.mu.mem_write(MOD_BASE + len(self.code) + 4, bytes(cfg))

    def _call_mod(self, off: int, reason: int) -> str:
        before = sum(len(v) for v in self.logs.values())
        mu = self.mu
        mu.reg_write(A.UC_ARM_REG_R0, reason)
        mu.reg_write(A.UC_ARM_REG_SP, STACK_VA + 0xF0000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP_VA | 1)
        mu.emu_start((MOD_BASE + off) | 1, STOP_VA, count=5_000_000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP_VA
        all_logs = b"".join(self.logs.values())
        return all_logs[before:].decode("ascii", errors="replace")

    def on(self, reason: int = 1) -> str:
        return self._call_mod(self.on_off, reason)

    def off(self, reason: int = 0) -> str:
        return self._call_mod(self.off_off, reason)

    def avcam_bytes(self) -> bytes:
        return bytes(self.mu.mem_read(AVCAM_VA, self.avcam_len))

    def sabin_bytes(self, vpath: str) -> bytes:
        return bytes(self.vfs[self._resolve(vpath)].data)

    def read_pa_u32(self, pa: int) -> int:
        return struct.unpack("<I", self.mu.mem_read(pa + VA2PA, 4))[0]

    def write_pa_u32(self, pa: int, val: int) -> None:
        self.mu.mem_write(pa + VA2PA, struct.pack("<I", val))

    def sony_lookup_avc(self, width: int, height: int, frame: int, qual: int, extra: int = -1) -> int:
        """Execute Sony's real config_start_param_avc lookup (0x639D78DC) in Unicorn."""
        mu = self.mu
        mu.mem_write(CTX_VA, bytes(0x1000))
        param = bytearray(0x88)
        struct.pack_into("<HH", param, 0x08, width, height)
        struct.pack_into("<I", param, 0x14, 4)  # type = AVC
        struct.pack_into("<I", param, 0x18, extra & 0xFFFFFFFF)
        struct.pack_into("<I", param, 0x1C, 0)
        struct.pack_into("<I", param, 0x20, frame)
        struct.pack_into("<I", param, 0x34, qual)
        mu.mem_write(PARAM_VA, bytes(param))

        # Stub Sony's logger calls inside 0x639D78DC
        def stub_noop(m: uc.Uc, addr: int, _sz: int, _ud: object) -> None:
            if addr in (SONY_LOG_STUB1_VA, SONY_LOG_STUB2_VA):
                m.reg_write(A.UC_ARM_REG_R0, 0)
                m.reg_write(A.UC_ARM_REG_PC, m.reg_read(A.UC_ARM_REG_LR))

        h = mu.hook_add(uc.UC_HOOK_CODE, stub_noop, begin=0x639D0000, end=0x63E00000)
        try:
            mu.reg_write(A.UC_ARM_REG_R0, CTX_VA)
            mu.reg_write(A.UC_ARM_REG_R1, PARAM_VA)
            mu.reg_write(A.UC_ARM_REG_SP, STACK_VA + 0x80000)
            mu.reg_write(A.UC_ARM_REG_LR, STOP_VA | 1)
            mu.emu_start(SONY_AVC_LOOKUP_VA | 1, STOP_VA, count=500_000)
            assert mu.reg_read(A.UC_ARM_REG_PC) == STOP_VA
        finally:
            mu.hook_del(h)
        return struct.unpack("<I", mu.mem_read(CTX_VA + 0x7E0, 4))[0]

    def sony_marshal_avc(self, row_va: int) -> dict[str, int]:
        """Execute Sony's real config_start_param marshaller (0x639D6D20) in Unicorn."""
        mu = self.mu
        mu.mem_write(CTX_VA, bytes(0x1000))
        mu.mem_write(MSG_VA, bytes(0x200))
        struct.pack_into("<I", mu.mem_read(CTX_VA, 4), 0, 0)
        mu.mem_write(CTX_VA + 0x6F8, struct.pack("<I", 4))  # AVC
        mu.mem_write(CTX_VA + 0x78C, struct.pack("<I", 1))
        mu.mem_write(CTX_VA + 0x7B0, struct.pack("<I", 0))
        mu.mem_write(CTX_VA + 0x7B4, struct.pack("<I", 0))
        mu.mem_write(CTX_VA + 0x7B8, struct.pack("<I", 0))
        mu.mem_write(CTX_VA + 0x7E0, struct.pack("<I", row_va))

        def stub_noop(m: uc.Uc, addr: int, _sz: int, _ud: object) -> None:
            if addr in (SONY_LOG_STUB1_VA, SONY_LOG_STUB2_VA, 0x635DD620, 0x639D8DA8):
                m.reg_write(A.UC_ARM_REG_R0, 0)
                m.reg_write(A.UC_ARM_REG_PC, m.reg_read(A.UC_ARM_REG_LR))

        h = mu.hook_add(uc.UC_HOOK_CODE, stub_noop, begin=0x635D0000, end=0x63E00000)
        try:
            mu.reg_write(A.UC_ARM_REG_R0, CTX_VA)
            mu.reg_write(A.UC_ARM_REG_R1, MSG_VA)
            mu.reg_write(A.UC_ARM_REG_SP, STACK_VA + 0x80000)
            mu.reg_write(A.UC_ARM_REG_LR, STOP_VA | 1)
            mu.emu_start(SONY_AVC_MARSHAL_VA | 1, STOP_VA, count=500_000)
            assert mu.reg_read(A.UC_ARM_REG_PC) == STOP_VA
        finally:
            mu.hook_del(h)

        msg = bytes(mu.mem_read(MSG_VA, 0x100))
        return {
            "M": msg[0x94],
            "N": struct.unpack_from("<H", msg, 0x98)[0],
            "Nd": struct.unpack_from("<H", msg, 0x9A)[0],
            "slices": msg[0x9D],
            "entropy": msg[0x9E],
            "profile_idc": msg[0x9F],
            "level_idc": msg[0xA0],
            "chroma": msg[0xA1],
            "bit_depth": msg[0xA2],
            "tgt_word": struct.unpack_from("<I", msg, 0xAC)[0],
            "peak_word": struct.unpack_from("<I", msg, 0xB0)[0],
            "cpb_word": struct.unpack_from("<I", msg, 0xB4)[0],
        }


class TestSonyFirmwareTablesAndCode(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.avcam, cls.sabin = _load_dump()

    def test_oril_header_and_sabin_hashes(self) -> None:
        w0, w1, w2 = struct.unpack_from("<3I", self.avcam, 0)
        dva, dsz = struct.unpack_from("<2I", self.avcam, 0xB8)
        self.assertEqual((w0, w1, w2), (0xEA00000A, 0x4C49524F, 4))
        self.assertEqual((dva, dsz), (0x644F1000, 0x000D0798))
        for vpath, (exp_sz, exp_stock_fnv, _corr) in SABIN_FILES.items():
            data = self.sabin[vpath]
            self.assertEqual(len(data), exp_sz, vpath)
            self.assertEqual(fnv1a_32(data), exp_stock_fnv, vpath)

    def test_avc_and_create_ch_tables_match_stock(self) -> None:
        # 4K rows 0..5
        expected_4k = [
            (0, 2, 11, 0x000F0003, 0x0800001E, 0x00172068, 7, 0x2FAE, 5, 0x31974),
            (1, 3, 11, 0x000C0003, 0x08000018, 0x00172068, 7, 0x2FAE, 5, 0x31974),
            (2, 2, 12, 0x000F0003, 0x0800001E, 0x000D9700, 6, 0x3937, 4, 0x3D08F),
            (3, 3, 12, 0x000C0003, 0x08000018, 0x000D9700, 6, 0x3937, 4, 0x3D08F),
            (4, 5, 11, 0x000C0003, 0x08000018, 0x00172068, 7, 0x2FAE, 5, 0x31974),
            (5, 5, 12, 0x000C0003, 0x08000018, 0x000D9700, 6, 0x3937, 4, 0x3D08F),
        ]
        for r, frm, qual, mn, idr, tv, ps, pv, cs, cv in expected_4k:
            off = (BB_ROW_BASE_PA - AVCAM_PA) + r * BB_ROW_STRIDE
            self.assertEqual(struct.unpack_from("<II", self.avcam, off), (4, 0x08700F00))
            self.assertEqual(struct.unpack_from("<I", self.avcam, off + 0x0C)[0], frm)
            self.assertEqual(struct.unpack_from("<I", self.avcam, off + 0x14)[0], qual)
            self.assertEqual(struct.unpack_from("<III", self.avcam, off + 0x1C), (mn, idr, 0x01336401))
            self.assertEqual(
                struct.unpack_from("<6I", self.avcam, off + 0x34), (0, tv, ps, pv, cs, cv)
            )
            ch_off = (CINE_CH_4K_BASE_PA - AVCAM_PA) + r * CINE_CH_STRIDE
            self.assertEqual(self.avcam[ch_off : ch_off + 6], bytes.fromhex("000101030507"))

        # HD rows 10..14
        expected_hd = [
            (10, 0, 0x001E0003, 0x0400003C, 0x012A6401),
            (11, 1, 0x00180003, 0x04000030, 0x012A6401),
            (12, 2, 0x000F0003, 0x0400001E, 0x01296401),
            (13, 3, 0x000C0003, 0x04000018, 0x01296401),
            (14, 5, 0x000C0003, 0x04000018, 0x01296401),
        ]
        for idx, (r, frm, mn, idr, prof) in enumerate(expected_hd):
            off = (BB_ROW_BASE_PA - AVCAM_PA) + r * BB_ROW_STRIDE
            self.assertEqual(struct.unpack_from("<II", self.avcam, off), (4, 0x04380780))
            self.assertEqual(struct.unpack_from("<I", self.avcam, off + 0x0C)[0], frm)
            self.assertEqual(struct.unpack_from("<I", self.avcam, off + 0x14)[0], 13)
            self.assertEqual(struct.unpack_from("<III", self.avcam, off + 0x1C), (mn, idr, prof))
            self.assertEqual(
                struct.unpack_from("<6I", self.avcam, off + 0x34),
                (0, 0x000BEBC1, 6, 0x3937, 4, 0x3D08F),
            )
            ch_off = (CINE_CH_HD_BASE_PA - AVCAM_PA) + idx * CINE_CH_STRIDE
            self.assertEqual(self.avcam[ch_off : ch_off + 6], bytes.fromhex("000101030507"))

    def test_sony_stock_lookup_and_marshaller(self) -> None:
        m = A6100VideoMachine(None, self.avcam, self.sabin)
        row0_va = m.sony_lookup_avc(3840, 2160, 2, 11)
        self.assertEqual(row0_va, BB_ROW_BASE_PA + VA2PA)
        msg0 = m.sony_marshal_avc(row0_va)
        self.assertEqual((msg0["M"], msg0["N"], msg0["Nd"], msg0["slices"]), (3, 15, 30, 8))
        self.assertEqual((msg0["profile_idc"], msg0["level_idc"], msg0["chroma"]), (100, 0x33, 1))
        self.assertEqual((msg0["tgt_word"], msg0["peak_word"], msg0["cpb_word"]), (0x17206800, 0x2FAE07, 0x3197405))

        row10_va = m.sony_lookup_avc(1920, 1080, 0, 13)
        self.assertEqual(row10_va, BB_ROW_BASE_PA + 10 * BB_ROW_STRIDE + VA2PA)
        msg10 = m.sony_marshal_avc(row10_va)
        self.assertEqual((msg10["M"], msg10["N"], msg10["Nd"], msg10["slices"]), (3, 30, 60, 4))
        self.assertEqual((msg10["profile_idc"], msg10["level_idc"]), (100, 0x2A))


class TestBitrateBoostMod(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.avcam, cls.sabin = _load_dump()
        cls.blob = MOD_BB_PATH.read_bytes()

    def test_smod_header(self) -> None:
        info = parse_smod(self.blob, MOD_BB_PATH.name).to_dict()
        self.assertEqual((info["version"], info["name"], info["hook_count"]), (2, "Bitrate Boost", 0))
        self.assertEqual(info["flags"], 0x20)

    def test_on_combinations_sony_marshaller_and_off_restore(self) -> None:
        m = A6100VideoMachine(self.blob, self.avcam, self.sabin)
        # Default: HD 100M, 4K Stock 100M, 4 slices, Stock GOP
        log = m.on()
        self.assertIn(" st=ok ", log, log)
        self.assertIn(" hd=100 4k=100 sl=4 gop=0 ", log, log)
        self.assertEqual(m.read_pa_u32(BB_ROW_BASE_PA + 10 * BB_ROW_STRIDE + 0x38), 0x00172068)
        self.assertEqual(m.read_pa_u32(BB_ROW_BASE_PA + 10 * BB_ROW_STRIDE + 0x24), 0x01336401)

        # Max combo: HD 100M, 4K 240M, 8 slices, Short no-B GOP
        m.set_cfg([0, 3, 1, 2])
        log = m.on()
        self.assertIn(" st=ok ", log, log)
        self.assertIn(" hd=100 4k=240 sl=8 gop=2 ", log, log)

        # Verify Sony's own lookup + marshaller reads the patched 4K 240M row 0 and HD 100M row 10
        row0_va = m.sony_lookup_avc(3840, 2160, 2, 11)
        self.assertEqual(row0_va, BB_ROW_BASE_PA + VA2PA)
        msg0 = m.sony_marshal_avc(row0_va)
        self.assertEqual((msg0["M"], msg0["N"], msg0["Nd"], msg0["slices"]), (1, 6, 12, 8))
        self.assertEqual((msg0["tgt_word"], msg0["peak_word"], msg0["cpb_word"]), (0x3780FB00, 0x726F07, 0x7704B05))

        row10_va = m.sony_lookup_avc(1920, 1080, 0, 13)
        msg10 = m.sony_marshal_avc(row10_va)
        self.assertEqual((msg10["M"], msg10["N"], msg10["Nd"], msg10["slices"]), (1, 15, 30, 8))
        self.assertEqual((msg10["profile_idc"], msg10["level_idc"]), (100, 0x33))
        self.assertEqual((msg10["tgt_word"], msg10["peak_word"], msg10["cpb_word"]), (0x17206800, 0x2FAE07, 0x3197405))

        # HD Stock 50M + 4K 150M + 4 slices + Short GOP
        m.set_cfg([1, 1, 0, 1])
        log = m.on()
        self.assertIn(" hd=50 4k=150 sl=4 gop=1 st=ok ", log, log)
        self.assertEqual(m.read_pa_u32(BB_ROW_BASE_PA + 10 * BB_ROW_STRIDE + 0x38), 0x000BEBC1)
        self.assertEqual(m.read_pa_u32(BB_ROW_BASE_PA + 0x38), 0x0022B09C)

        # OFF restores 100% of av-cam.bin byte-for-byte
        log = m.off()
        self.assertIn(" st=ok ", log, log)
        self.assertEqual(m.avcam_bytes(), self.avcam)

    def test_fail_closed_guards(self) -> None:
        m = A6100VideoMachine(self.blob, self.avcam, self.sabin)
        m.deny_open.add("/dev/mem")
        self.assertIn(" err=open", m.on())
        self.assertEqual(m.avcam_bytes(), self.avcam)
        m.deny_open.clear()

        # Wrong ORIL header
        m.write_pa_u32(AVCAM_PA + 0xB8, 0xDEADBEEF)
        self.assertIn(" err=oril_hdr", m.on())
        m.write_pa_u32(AVCAM_PA + 0xB8, 0x644F1000)
        self.assertEqual(m.avcam_bytes(), self.avcam)

        # Corrupted row word
        m.write_pa_u32(BB_ROW_BASE_PA + 0x38, 0x12345678)
        self.assertIn(" err=preflight ", m.on())
        m.write_pa_u32(BB_ROW_BASE_PA + 0x38, 0x00172068)
        self.assertEqual(m.avcam_bytes(), self.avcam)


class TestCine422Mod(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.avcam, cls.sabin = _load_dump()
        cls.blob = MOD_CINE_PATH.read_bytes()

    def test_smod_header(self) -> None:
        info = parse_smod(self.blob, MOD_CINE_PATH.name).to_dict()
        self.assertEqual((info["version"], info["name"], info["hook_count"]), (2, "Cine422", 0))
        self.assertEqual(info["flags"], 0x20)

    def test_modes_marshaller_dcv_and_off_restore(self) -> None:
        m = A6100VideoMachine(self.blob, self.avcam, self.sabin)

        # Mode 0: 4K 10b 4:2:0 @ 200M, Short no-B, DCV Soft 50%
        m.set_cfg([0, 2, 0, 0])
        log = m.on()
        self.assertIn(" st=ok dcv=mmm nr=- ", log, log)
        row0_va = m.sony_lookup_avc(3840, 2160, 2, 11)
        msg0 = m.sony_marshal_avc(row0_va)
        self.assertEqual((msg0["profile_idc"], msg0["level_idc"], msg0["chroma"], msg0["bit_depth"]), (0x6E, 0x33, 1, 1))
        self.assertEqual((msg0["M"], msg0["N"], msg0["Nd"]), (1, 6, 12))
        self.assertEqual((msg0["tgt_word"], msg0["peak_word"], msg0["cpb_word"]), (0x2E40D100, 0x5F5D07, 0x632E905))
        for vpath, (exp_sz, _stk, exp_corr) in SABIN_FILES.items():
            d = m.sabin_bytes(vpath)
            self.assertEqual(len(d), exp_sz)
            self.assertEqual(fnv1a_32(d), exp_corr)

        # Mode 1: 4K 10b 4:2:2 All-Intra (capped at 100M even if cfg[1]=3), DCV Stock
        m.set_cfg([1, 3, 2, 1])
        log = m.on()
        self.assertIn(" st=ok dcv=uuu nr=- ", log, log)
        msg0 = m.sony_marshal_avc(row0_va)
        self.assertEqual((msg0["profile_idc"], msg0["level_idc"], msg0["chroma"], msg0["bit_depth"]), (0x7A, 0x33, 2, 1))
        self.assertEqual((msg0["M"], msg0["N"], msg0["Nd"]), (1, 1, 1))
        self.assertEqual((msg0["tgt_word"], msg0["peak_word"], msg0["cpb_word"]), (0x17206800, 0x2FAE07, 0x3197405))
        for vpath, orig in self.sabin.items():
            self.assertEqual(m.sabin_bytes(vpath), orig)

        # Mode 2: 4K 8b 4:2:2, Short GOP (forced no-B), DCV Soft 50%
        m.set_cfg([2, 3, 1, 0])
        log = m.on()
        self.assertIn(" st=ok dcv=mmm nr=- ", log, log)
        msg0 = m.sony_marshal_avc(row0_va)
        self.assertEqual((msg0["profile_idc"], msg0["chroma"], msg0["bit_depth"]), (0x7A, 2, 0))
        self.assertEqual((msg0["M"], msg0["N"], msg0["Nd"]), (1, 6, 12))

        # OFF restores 100% of av-cam.bin AND /usr/sabin/ byte-for-byte
        log = m.off()
        self.assertIn(" st=ok dcv=uuu nr=- ", log, log)
        self.assertEqual(m.avcam_bytes(), self.avcam)
        for vpath, orig in self.sabin.items():
            self.assertEqual(m.sabin_bytes(vpath), orig)

    def test_fail_closed_guards(self) -> None:
        m = A6100VideoMachine(self.blob, self.avcam, self.sabin)
        m.deny_open.add("/dev/mem")
        self.assertIn(" st=open_err", m.on())
        m.deny_open.clear()

        m.write_pa_u32(AVCAM_PA + 0xBC, 0xBAD00000)
        self.assertIn(" st=oril_err", m.on())
        m.write_pa_u32(AVCAM_PA + 0xBC, 0x000D0798)

        m.write_pa_u32(CINE_CH_4K_BASE_PA, 0xDEADBEEF)
        self.assertIn(" st=preflight_err", m.on())
        m.write_pa_u32(CINE_CH_4K_BASE_PA, 0x03010100)
        self.assertEqual(m.avcam_bytes(), self.avcam)


class TestDcvSoftMod(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.avcam, cls.sabin = _load_dump()
        cls.blob = MOD_DCV_PATH.read_bytes()

    def test_smod_header(self) -> None:
        info = parse_smod(self.blob, MOD_DCV_PATH.name).to_dict()
        self.assertEqual((info["version"], info["name"], info["hook_count"]), (2, "DCV Soft 50%", 0))
        self.assertEqual(info["flags"], 0)

    def test_on_idempotent_off_restore_and_guards(self) -> None:
        m = A6100VideoMachine(self.blob, self.avcam, self.sabin)
        log = m.on()
        self.assertIn("DCV_ON  g=1/2 mov=m 4k=m bay=m", log, log)
        for vpath, (exp_sz, _stk, exp_corr) in SABIN_FILES.items():
            d = m.sabin_bytes(vpath)
            self.assertEqual(len(d), exp_sz)
            self.assertEqual(fnv1a_32(d), exp_corr)

        # Second ON is idempotent ('a' = already active own mount)
        log2 = m.on()
        self.assertIn("DCV_ON  g=1/2 mov=a 4k=a bay=a", log2, log2)

        # OFF restores 100% stock
        log_off = m.off()
        self.assertIn("DCV_OFF g=1/2 mov=u 4k=u bay=u", log_off, log_off)
        for vpath, orig in self.sabin.items():
            self.assertEqual(m.sabin_bytes(vpath), orig)

        # Second OFF reports already stock ('s')
        self.assertIn("DCV_OFF g=1/2 mov=s 4k=s bay=s", m.off())

        # Symlink staging directory guard
        m2 = A6100VideoMachine(self.blob, self.avcam, self.sabin)
        m2.vfs["/tmp_bt/mods/dcv_soft"] = _VfsNode(mode=0o120777, ino=999, dev=2)
        self.assertIn("DCV_ON  g=1/2 mov=d 4k=d bay=d", m2.on())
        for vpath, orig in self.sabin.items():
            self.assertEqual(m2.sabin_bytes(vpath), orig)

        # Foreign mount guard (different st_ino with corrected bytes)
        m3 = A6100VideoMachine(self.blob, self.avcam, self.sabin)
        m3.on()
        corr_mov = m3.sabin_bytes("/usr/sabin/dcv_psf_table_movie.bin")
        m3.off()
        m3.vfs["/foreign_mov.bin"] = _VfsNode(data=corr_mov, mode=0o100644, ino=8888, dev=3)
        m3.mounts["/usr/sabin/dcv_psf_table_movie.bin"] = "/foreign_mov.bin"
        self.assertIn("DCV_ON  g=1/2 mov=f 4k=m bay=m", m3.on())
        self.assertIn("DCV_OFF g=1/2 mov=f 4k=u bay=u", m3.off())
        self.assertEqual(m3.mounts.get("/usr/sabin/dcv_psf_table_movie.bin"), "/foreign_mov.bin")


if __name__ == "__main__":
    unittest.main()
