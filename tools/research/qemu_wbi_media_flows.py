"""Headless QEMU WBI interactive playback, still capture, and movie recording runner (Frontier F01)."""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from project_paths import PROJECT_ROOT
from tools.research.inventory import digest
from tools.research.qemu_headless_receipt import (
    BSS_SCAN_PA,
    BSS_SCAN_SIZE,
    find_sequencer_in_ram,
    find_sequencer_table_va,
)
from tools.research.qemu_media import (
    SD_DRIVE,
    SD_NODE,
    create_sdhc_fat32_image,
    verify_photo,
    verify_playback,
)

DEFAULT_SUBMICRO_SHA = '7dfdd07a5b9292ec20187c934663f39bc470718372d33a4d9e2a7872fbc664c2'


def build_high_contrast_jpeg(width: int = 640, height: int = 480) -> bytes:
    """Create a deterministic DCF/Exif baseline SOF0 4:2:2 RGB JPEG fixture."""
    from PIL import Image, ImageDraw

    img = Image.new('RGB', (width, height), (20, 40, 180))
    draw = ImageDraw.Draw(img)
    draw.rectangle((40, 40, width // 2 - 20, height - 40), fill=(240, 210, 30))
    draw.rectangle((width // 2 + 20, 40, width - 40, height // 2 - 20), fill=(230, 40, 40))
    draw.rectangle((width // 2 + 20, height // 2 + 20, width - 40, height - 40), fill=(30, 220, 90))
    exif = img.getexif()
    exif[0x010F] = 'SONY'
    exif[0x0110] = 'ILCE-6400'
    exif[0x0112] = 1
    buf = io.BytesIO()
    img.save(
        buf,
        format='JPEG',
        quality=92,
        subsampling=1,
        optimize=False,
        progressive=False,
        exif=exif.tobytes(),
    )
    data = buf.getvalue()
    # Strip JFIF APP0 when Pillow emits it before APP1 so SOI is immediately followed by Exif APP1 (DCF 2.0).
    if data[:4] == b'\xff\xd8\xff\xe0' and len(data) >= 6:
        app0_len = struct.unpack_from('>H', data, 4)[0]
        if 4 + app0_len < len(data) and data[4 + app0_len : 6 + app0_len] == b'\xff\xe1':
            data = data[:2] + data[4 + app0_len :]
    return data


def validate_mp4_clip(data: bytes) -> dict:
    """Validate ISO BMFF / XAVC S MP4 top-level box framing with no trailing garbage."""
    if len(data) < 24:
        raise ValueError(f'MP4 clip too short ({len(data)} bytes)')
    boxes: list[tuple[str, int]] = []
    off = 0
    while off < len(data):
        if off + 8 > len(data):
            raise ValueError(f'Truncated trailing MP4 header at {off} ({len(data) - off} bytes left)')
        size, box_type_b = struct.unpack_from('>I4s', data, off)
        box_type = box_type_b.decode('latin1')
        min_size = 8
        if size == 1:
            if off + 16 > len(data):
                raise ValueError(f'Truncated extended MP4 box at {off}')
            size = struct.unpack_from('>Q', data, off + 8)[0]
            min_size = 16
        elif size == 0:
            size = len(data) - off
        if size < min_size or off + size > len(data):
            raise ValueError(f'Invalid MP4 box {box_type!r} size {size} at {off}')
        boxes.append((box_type, size))
        off += size
    types = [t for t, _ in boxes]
    if 'ftyp' not in types or 'moov' not in types or 'mdat' not in types:
        raise ValueError(f'MP4 missing required ftyp/moov/mdat boxes: {types}')
    return {'format': 'MP4', 'bytes': len(data), 'boxes': boxes}


def validate_avchd_mts(data: bytes) -> dict:
    """Validate 192-byte BDAV MPEG-TS packet framing for AVCHD .MTS clips."""
    if len(data) < 192 or len(data) % 192 != 0:
        raise ValueError(f'AVCHD .MTS length {len(data)} is not a positive multiple of 192 bytes')
    packets = len(data) // 192
    for idx in range(packets):
        if data[idx * 192 + 4] != 0x47:
            raise ValueError(f'Missing 0x47 MPEG-TS sync byte in BDAV packet {idx}')
    return {'format': 'AVCHD_MTS', 'bytes': len(data), 'packets': packets}


def build_wbi_env(
    *,
    run_dir: Path,
    sd_image: Path,
    sd_sha256: str,
    qmp_sock: Path,
    ser_sock: Path,
    ulogio: Path | None = None,
    qemu_dir: Path | None = None,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
    submicro_frames: Path | None = None,
    submicro_sha256: str | None = None,
    icount: bool = True,
) -> dict[str, str]:
    """Build opt-in QEMU environment for F01 WBI capture/playback/movie flows."""
    qdir = qemu_dir or Path(os.environ.get('A6400_QEMU_DIR', str(Path.home() / 'sony-a6400-qemu-11.1.3')))
    ddir = data_dir or (
        Path(os.environ['A6400_QEMU_DATA_DIR'])
        if os.environ.get('A6400_QEMU_DATA_DIR')
        else (PROJECT_ROOT / 'qemu-a6400/data')
    )
    sm_path = submicro_frames or (ddir / 'submicro-frames-powered.bin')
    sm_sha = submicro_sha256 or (
        digest(sm_path) if sm_path.is_file() else DEFAULT_SUBMICRO_SHA
    )
    extra = f'-qmp unix:{qmp_sock},server=on,wait=off'
    if icount:
        extra = f'-icount shift=0,sleep=on {extra}'
    env = dict(
        os.environ,
        A6400_QEMU_DIR=str(qdir),
        RUN_DIR=str(run_dir),
        TIMEOUT='0',
        ULOGIO=str(ulogio) if ulogio is not None else '',
        SUBMICRO_FRAMES=str(sm_path),
        SUBMICRO_FRAMES_SHA=sm_sha,
        SUBMICRO_LENS_POWER='1',
        EMOUNT_LENS='none',
        SD_IMAGE=str(sd_image),
        SD_SHA256=sd_sha256,
        SD_UHS_U3='1',
        STILL_CAPTURE='1',
        LIVEVIEW_SOURCE='bars',
        ZMA1_STARTUP='1',
        ZMA1_JPEG_FILL='1',
        ZMA1_JPEG_DECODE='1',
        MOVIE_CODEC_HLE='1',
        REAR_CONTROLS='1',
        SHUTTER_EDGE_IRQ='1',
        EVSEL_LATE_US='500',
        CAMPIG_ENABLE_READBACK='1',
        SGC1_EVENT_A='1',
        WORK_DMA='1',
        DDRB_CONTROL='1',
        DFS_CONTROL='1',
        PERIPHERALS='1',
        CLKRST_MODEL='1',
        HDMI_PLUGGED='0',
        SERIAL=f'unix:{ser_sock},server=on,wait=off',
        QEMU_EXTRA=extra,
    )
    if (ddir / 'boot-manifest.json').is_file():
        env['A6400_QEMU_DATA_DIR'] = str(ddir)
        env.pop('A6400_PACKAGED_DATA_DIR', None)
    else:
        env['A6400_PACKAGED_DATA_DIR'] = str(ddir)
        env.pop('A6400_QEMU_DATA_DIR', None)
    resolved_idt = idt_cam if idt_cam is not None else (
        ddir / 'idt_cam.bin' if (ddir / 'idt_cam.bin').is_file() else None
    )
    if resolved_idt is not None:
        env['IDT_CAM'] = str(resolved_idt)
    for forbidden in ('GATE_FORCE_PROBE', 'ENTRY_FORCE_PROBE'):
        env.pop(forbidden, None)
    return env


def _mbr_part1_offset(sd_image: Path) -> int:
    """Return byte offset of MBR partition 1 after validating the boot signature."""
    with sd_image.open('rb') as f:
        mbr = f.read(512)
    if len(mbr) < 512 or mbr[510:512] != b'\x55\xaa':
        raise RuntimeError(f'Missing MBR 0x55AA boot signature in {sd_image}')
    part_type = mbr[446 + 4]
    part_lba, part_sectors = struct.unpack_from('<II', mbr, 446 + 8)
    if part_type == 0 or part_lba == 0 or part_sectors == 0:
        raise RuntimeError(f'Invalid MBR partition 1 entry in {sd_image}')
    return part_lba * 512


def export_sd_tree(sd_image: Path, dest_dir: Path) -> list[str]:
    """Export all files from MBR partition 1 of a FAT SD image into dest_dir."""
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    mtools_env = {**os.environ, 'MTOOLS_SKIP_CHECK': '1'}
    spec = f'{sd_image}@@{_mbr_part1_offset(sd_image)}'
    ls_res = subprocess.run(
        ['mdir', '-b', '-/', '-i', spec, '::/'],
        capture_output=True, text=True, env=mtools_env,
    )
    if ls_res.returncode != 0:
        err = ls_res.stderr
        is_empty_err = ('Cannot initialize' not in err) and (
            'No such file' in err or 'not found' in err
        )
        if not is_empty_err:
            raise RuntimeError(f'mdir failed (rc={ls_res.returncode}): {err.strip()}')
    if ls_res.stdout.strip():
        subprocess.run(
            ['mcopy', '-n', '-s', '-i', spec, '::/*', str(dest_dir)],
            check=True, capture_output=True, text=True, env=mtools_env,
        )
    return [
        p.relative_to(dest_dir).as_posix()
        for p in sorted(dest_dir.rglob('*'))
        if p.is_file()
    ]


def count_nonblack_pixels(ppm_path: Path) -> int:
    """Count non-zero RGB pixels in a binary P6 PPM screendump."""
    raw = ppm_path.read_bytes()
    tokens: list[bytes] = []
    pos = 0
    n = len(raw)
    while len(tokens) < 4:
        while pos < n and raw[pos] in b' \t\r\n':
            pos += 1
        if pos >= n:
            raise ValueError(f'Truncated PPM header in {ppm_path}')
        if raw[pos] == ord('#'):
            nl = raw.find(b'\n', pos)
            pos = n if nl < 0 else nl + 1
            continue
        start = pos
        while pos < n and raw[pos] not in b' \t\r\n#':
            pos += 1
        tokens.append(raw[start:pos])
    if tokens[0] != b'P6':
        raise ValueError(f'Expected P6 PPM in {ppm_path}, got {tokens[0]!r}')
    width, height, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if width <= 0 or height <= 0 or maxval != 255:
        raise ValueError(f'Unsupported PPM geometry/maxval {width}x{height} max={maxval}')
    if pos >= n or raw[pos] not in b' \t\r\n':
        raise ValueError(f'Missing single whitespace after PPM maxval in {ppm_path}')
    px = raw[pos + 1 :]
    expected = width * height * 3
    if len(px) != expected:
        raise ValueError(f'PPM pixel payload length {len(px)} != expected {expected}')
    return sum(1 for r, g, b in zip(px[0::3], px[1::3], px[2::3]) if r | g | b)


class WbiQemuSession:
    """Manage a headless QEMU WBI session with QMP screendumps and serial capture."""

    def __init__(
        self,
        out_dir: Path,
        sd_image: Path,
        sd_sha256: str,
        ulogio: Path | None = None,
        *,
        data_dir: Path | None = None,
        idt_cam: Path | None = None,
    ):
        self.out_dir = out_dir.resolve()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.sd_image = sd_image.resolve()
        self.sd_sha256 = sd_sha256
        self.ulogio = ulogio.resolve() if ulogio is not None else None
        self.data_dir = (
            data_dir.resolve()
            if data_dir is not None
            else (
                Path(os.environ['A6400_QEMU_DATA_DIR']).resolve()
                if os.environ.get('A6400_QEMU_DATA_DIR')
                else (PROJECT_ROOT / 'qemu-a6400/data').resolve()
            )
        )
        self.idt_cam = idt_cam.resolve() if idt_cam is not None else None
        self.sock_dir = Path(tempfile.mkdtemp(prefix='a6400-f01-'))
        self.qmp_sock = self.sock_dir / 'qmp.sock'
        self.ser_sock = self.sock_dir / 'ser.sock'
        self.proc: subprocess.Popen | None = None
        self.qmp = None
        self._stdout_f = None
        self._stderr_f = None
        self._ser: socket.socket | None = None
        self._reader_thread: threading.Thread | None = None
        self._stop_reader = threading.Event()
        self._ser_buf = bytearray()
        self._ser_lock = threading.Lock()
        self._rear_panel = None
        self._table_va, _ = find_sequencer_table_va(self.data_dir / 'av-cam.bin')

    def __enter__(self) -> 'WbiQemuSession':
        rp_dir = str(PROJECT_ROOT / 'qemu-a6400/tools')
        if rp_dir not in sys.path:
            sys.path.insert(0, rp_dir)
        import rear_panel
        self._rear_panel = rear_panel

        env = build_wbi_env(
            run_dir=self.out_dir / 'qemu-run',
            sd_image=self.sd_image,
            sd_sha256=self.sd_sha256,
            qmp_sock=self.qmp_sock,
            ser_sock=self.ser_sock,
            ulogio=self.ulogio,
            data_dir=self.data_dir,
            idt_cam=self.idt_cam,
        )
        try:
            self._stdout_f = open(self.out_dir / 'stdout.log', 'wb')
            self._stderr_f = open(self.out_dir / 'stderr.log', 'wb')
            self.proc = subprocess.Popen(
                ['bash', str(PROJECT_ROOT / 'qemu-a6400/run.sh')],
                env=env,
                stdout=self._stdout_f,
                stderr=self._stderr_f,
            )
            self.qmp = rear_panel.Qmp(self.qmp_sock, self.proc)
            self.qmp.socket.settimeout(30.0)
            ser = self._connect_unix(self.ser_sock)
            ser.settimeout(0.2)
            self._ser = ser
        except Exception:
            self.__exit__(None, None, None)
            raise

        def _reader() -> None:
            try:
                while not self._stop_reader.is_set():
                    try:
                        chunk = ser.recv(65536)
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    with self._ser_lock:
                        self._ser_buf.extend(chunk)
            finally:
                ser.close()

        self._reader_thread = threading.Thread(target=_reader, daemon=True)
        self._reader_thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop_reader.set()
        if self.qmp is not None:
            try:
                self.qmp.command('quit')
            except Exception:
                pass
            try:
                self.qmp.close()
            except Exception:
                pass
        if self.proc is not None:
            if self.proc.poll() is None:
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=2.0)
        elif self._ser is not None:
            try:
                self._ser.close()
            except OSError:
                pass
        if self._stdout_f is not None:
            self._stdout_f.close()
        if self._stderr_f is not None:
            self._stderr_f.close()
        with self._ser_lock:
            (self.out_dir / 'serial.log').write_bytes(bytes(self._ser_buf))
        shutil.rmtree(self.sock_dir, ignore_errors=True)

    def _connect_unix(self, path: Path, timeout: float = 25.0) -> socket.socket:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.connect(str(path))
                    return s
                except OSError:
                    s.close()
            if self.proc is not None and self.proc.poll() is not None:
                raise RuntimeError(f'QEMU exited early with rc={self.proc.returncode}')
            time.sleep(0.1)
        raise TimeoutError(f'Timed out waiting for {path}')

    def wait_serial(self, marker: bytes, timeout_s: float = 20.0) -> bool:
        """Poll the captured serial buffer until marker appears or timeout expires."""
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self._ser_lock:
                if marker in self._ser_buf:
                    return True
            if self.proc is not None and self.proc.poll() is not None:
                raise RuntimeError(f'QEMU exited early with rc={self.proc.returncode}')
            time.sleep(0.25)
        return False

    def screendump(self, tag: str) -> tuple[Path, int]:
        ppm = self.out_dir / f'{tag}.ppm'
        self.qmp.command('screendump', filename=str(ppm), device='vph', head=0)
        return ppm, count_nonblack_pixels(ppm)

    def read_sequencer(self) -> dict | None:
        dump = self.sock_dir / 'bss.bin'
        self.qmp.command('pmemsave', val=BSS_SCAN_PA, size=BSS_SCAN_SIZE, filename=str(dump))
        return find_sequencer_in_ram(dump.read_bytes(), self._table_va)

    def wait_liveview(self, max_steps: int = 30, step_sec: float = 5.0) -> dict:
        for step in range(max_steps):
            if self.proc is not None and self.proc.poll() is not None:
                raise RuntimeError(f'QEMU exited early during boot with rc={self.proc.returncode}')
            time.sleep(step_sec)
            elapsed = round((step + 1) * step_sec)
            _, nb = self.screendump(f'boot_{elapsed:03d}s')
            if nb >= 1000 and step >= 4:
                seq = self.read_sequencer()
                if seq is not None and seq.get('step', 0) >= 42:
                    return {'boot_wall_s': (step + 1) * step_sec, 'nonblack': nb, 'sequencer': seq}
        raise TimeoutError('Timed out waiting for WBI liveview + av-cam step 42')

    def press(self, key: str, settle_s: float = 2.0) -> None:
        self._rear_panel.press_control(self.qmp, key)
        if settle_s > 0:
            time.sleep(settle_s)

    def hold_shutter(self, half_s: float = 1.5, full_s: float = 1.5, settle_s: float = 6.0) -> None:
        """Drive physical two-stage shutter: S1 down -> S2 down -> S2 up -> S1 up."""
        def _ev(qcode: str, down: bool) -> None:
            self.qmp.command(
                'input-send-event',
                events=[{'type': 'key', 'data': {'key': {'type': 'qcode', 'data': qcode}, 'down': down}}],
            )
        _ev('s', True)
        time.sleep(half_s)
        _ev('spc', True)
        time.sleep(full_s)
        _ev('spc', False)
        _ev('s', False)
        if settle_s > 0:
            time.sleep(settle_s)

    def _sd_qdev(self) -> str:
        drives = [d for d in self.qmp.command('query-block') if d.get('device') == SD_DRIVE]
        if len(drives) != 1 or not drives[0].get('qdev'):
            raise RuntimeError(f'Expected single {SD_DRIVE} drive, got {drives}')
        return drives[0]['qdev']

    def insert_sd(self, settle_s: float = 4.0, *, wait_mount_s: float = 20.0) -> bool:
        """Hot-insert SD medium over QMP and wait for MMCD_IOCTL_MOUNT completion."""
        self.qmp.command('blockdev-insert-medium', id=self._sd_qdev(), **{'node-name': SD_NODE})
        mounted = self.wait_serial(b'MMCD_IOCTL_MOUNT] END', timeout_s=wait_mount_s)
        if settle_s > 0:
            time.sleep(settle_s)
        return mounted

    def eject_sd(self, settle_s: float = 1.0) -> None:
        self.qmp.command('blockdev-remove-medium', id=self._sd_qdev())
        time.sleep(settle_s)


def run_playback_flow(
    out_dir: Path,
    ulogio: Path | None,
    *,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
) -> dict:
    """Verify stock WBI playback of a seeded high-contrast JPEG on 4 GiB FAT32 SDHC."""
    out_dir.mkdir(parents=True, exist_ok=True)
    fixture_jpg = out_dir / 'fixture.jpg'
    jpg_bytes = build_high_contrast_jpeg()
    fixture_jpg.write_bytes(jpg_bytes)
    sd_img = out_dir / 'sd_playback.img'
    sd_img.unlink(missing_ok=True)
    create_sdhc_fat32_image(
        sd_img, size_gib=4, files={'DCIM/100MSDCF/DSC00001.JPG': jpg_bytes},
    )
    with WbiQemuSession(out_dir, sd_img, digest(sd_img), ulogio, data_dir=data_dir, idt_cam=idt_cam) as sess:
        boot = sess.wait_liveview()
        sess.press('play', settle_s=4.0)
        empty_ppm, empty_nb = sess.screendump('play_empty')
        sess.press('play', settle_s=3.0)
        sess.screendump('back_to_liveview')
        sess.insert_sd(settle_s=4.0)
        sess.screendump('after_sd_insert')
        sess.press('play', settle_s=6.0)
        inserted_ppm, inserted_nb = sess.screendump('play_inserted_1')
        for idx in range(2, 6):
            if inserted_nb >= 20000:
                break
            time.sleep(3.0)
            inserted_ppm, inserted_nb = sess.screendump(f'play_inserted_{idx}')
        sess.eject_sd()
    verification = verify_playback(fixture_jpg, empty_ppm, inserted_ppm)
    receipt = {
        'flow': 'playback',
        'boot': boot,
        'empty_nonblack': empty_nb,
        'inserted_nonblack': inserted_nb,
        'verification': verification,
    }
    (out_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def run_capture_flow(
    out_dir: Path,
    ulogio: Path | None,
    *,
    verify_reopen: bool = True,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
) -> dict:
    """Verify two-stage shutter still capture -> DCIM JPEG -> optional reopen."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sd_img = out_dir / 'sd_capture.img'
    sd_img.unlink(missing_ok=True)
    create_sdhc_fat32_image(sd_img, size_gib=4)
    before_dir = out_dir / 'export_before'
    after_dir = out_dir / 'export_after'
    reopen_dir = out_dir / 'export_reopened'
    export_sd_tree(sd_img, before_dir)

    with WbiQemuSession(out_dir / 'run1', sd_img, digest(sd_img), ulogio, data_dir=data_dir, idt_cam=idt_cam) as sess:
        boot = sess.wait_liveview()
        sess.insert_sd(settle_s=4.0)
        sess.screendump('before_shutter')
        sess.hold_shutter(half_s=1.5, full_s=1.5, settle_s=6.0)
        sess.screendump('after_shutter')
        sess.eject_sd()

    after_files = export_sd_tree(sd_img, after_dir)
    reopened_arg = None
    reopen_boot = None
    if verify_reopen:
        sha_after = digest(sd_img)
        with WbiQemuSession(
            out_dir / 'run2_reopen', sd_img, sha_after, ulogio, data_dir=data_dir, idt_cam=idt_cam
        ) as sess2:
            reopen_boot = sess2.wait_liveview()
            sess2.insert_sd(settle_s=4.0)
            sess2.press('play', settle_s=5.0)
            sess2.screendump('reopen_playback')
            sess2.eject_sd()
        export_sd_tree(sd_img, reopen_dir)
        reopened_arg = reopen_dir

    photo_check = verify_photo(before_dir, after_dir, reopened=reopened_arg)
    receipt = {
        'flow': 'capture',
        'boot': boot,
        'reopen_boot': reopen_boot,
        'after_files': after_files,
        'photo_verification': photo_check,
    }
    (out_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def run_movie_flow(
    out_dir: Path,
    ulogio: Path | None,
    *,
    record_s: float = 5.0,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
) -> dict:
    """Verify stock WBI movie start/stop recording on UHS-I U3 SDHC."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sd_img = out_dir / 'sd_movie.img'
    sd_img.unlink(missing_ok=True)
    create_sdhc_fat32_image(sd_img, size_gib=4)
    export_dir = out_dir / 'export_movie'

    with WbiQemuSession(out_dir / 'run', sd_img, digest(sd_img), ulogio, data_dir=data_dir, idt_cam=idt_cam) as sess:
        boot = sess.wait_liveview()
        sess.insert_sd(settle_s=4.0)
        sess.press('movie', settle_s=record_s)
        _, rec_nb = sess.screendump('movie_recording')
        sess.press('movie', settle_s=5.0)
        _, stop_nb = sess.screendump('movie_stopped')
        sess.eject_sd()

    files = export_sd_tree(sd_img, export_dir)
    clips: list[dict] = []
    for p in sorted(export_dir.rglob('*')):
        if not p.is_file():
            continue
        suf = p.suffix.lower()
        if suf == '.mp4':
            clips.append({'path': p.relative_to(export_dir).as_posix(), **validate_mp4_clip(p.read_bytes())})
        elif suf == '.mts':
            clips.append({'path': p.relative_to(export_dir).as_posix(), **validate_avchd_mts(p.read_bytes())})
    if not clips:
        raise RuntimeError(f'No .MP4 or .MTS clip created on SD card; exported files={files}')
    receipt = {
        'flow': 'movie',
        'boot': boot,
        'recording_nonblack': rec_nb,
        'stopped_nonblack': stop_nb,
        'files': files,
        'clips': clips,
    }
    (out_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('flow', choices=('playback', 'capture', 'movie', 'all'))
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--ulogio', type=Path, default=None)
    parser.add_argument('--data-dir', type=Path, default=None)
    parser.add_argument('--idt-cam', type=Path, default=None)
    parser.add_argument('--verify-reopen', action='store_true')
    args = parser.parse_args()

    kw = {'data_dir': args.data_dir, 'idt_cam': args.idt_cam}
    if args.flow == 'playback':
        res = run_playback_flow(args.out_dir, args.ulogio, **kw)
    elif args.flow == 'capture':
        res = run_capture_flow(args.out_dir, args.ulogio, verify_reopen=args.verify_reopen, **kw)
    elif args.flow == 'movie':
        res = run_movie_flow(args.out_dir, args.ulogio, **kw)
    else:
        res = {
            'playback': run_playback_flow(args.out_dir / 'playback', args.ulogio, **kw),
            'capture': run_capture_flow(
                args.out_dir / 'capture', args.ulogio, verify_reopen=args.verify_reopen, **kw
            ),
            'movie': run_movie_flow(args.out_dir / 'movie', args.ulogio, **kw),
        }
    print(json.dumps(res, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
