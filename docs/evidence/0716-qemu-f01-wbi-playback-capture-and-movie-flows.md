# E0716 — QEMU `sony-a6400` WBI Media Flow Runner, Unit Verification, and Packaged-Input `ObjCntMgr` `LOAD_EVT` Boundary

```text
ID: E0716
Date: 2026-11-26
Claim: Adds the headless WBI playback, still-capture/reopen, and movie-recording harness (tools/research/qemu_wbi_media_flows.py) and unit tests (tests/test_qemu_wbi_media_flows.py), and documents live QEMU v11.1.3 observations on the repository's packaged-updater ILCE-6400 2.00 inputs (qemu-a6400/data/): full WBI boot reaches step 42 (0x0102) with liveview color bars + OSD, empty-slot Play, Menu navigation (Camera 1 File Format RAW->JPEG, Playback1, Setup1..5), Linux vfat mount/read/write on /dev/mmca1, and libmpr.so AVIMMGR DCIM detection (DCF[1]), while ObjCntMgr (libObj.so) fails LOAD_EVT with SendFsysCommand : [00011002] / Load Err = 0x on inspected packaged-input runs, blocking stock Play decode, Setup5 Format, still shutter, and movie recording.
Status: blocked-on-packaged-inputs (15/15 unit tests in tests.test_qemu_wbi_media_flows + tests.test_qemu_media PASS with pillow-13.0.0; live WBI media flows blocked at ObjCntMgr LOAD_EVT 0x00011002 on qemu-a6400/data/)
```

## Input and Tool Identities

| Artifact / Binary | Size | SHA-256 |
| --- | ---: | --- |
| Built QEMU `$A6400_QEMU_DIR/build/qemu-system-arm` (`v11.1.3` + `qemu-a6400` overlay) | 33,436,824 B | `7e488f2534ca6d59b79ecae5eb405e10b45ca5ee3827893cf1b72657530e42cb` |
| `qemu-a6400/data/av-cam.bin` (`ILCE-6400` 2.00 packaged) | 16,674,456 B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `qemu-a6400/data/nflasha3-Image` (`ILCE-6400` 2.00 packaged) | 4,085,888 B | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `qemu-a6400/data/nflasha3-initrd` (`ILCE-6400` 2.00 packaged) | 3,963,904 B | `15803c2d5e2ba7be50de08edc87f7cce335f1763b38a814a133cce2663a13e83` |
| `qemu-a6400/data/setting.tar` (`Backup.bin` `1,148,036 B` + `kemco.txt`) | 1,157,120 B | `a9d680acf98ac433c288d78590c4ee3981714bd0969cb5fb80450a12b9bfd871` |
| `qemu-a6400/data/submicro-frames-powered.bin` | 384 B | `7dfdd07a5b9292ec20187c934663f39bc470718372d33a4d9e2a7872fbc664c2` |
| Staged `ulogio-a6400-wbi.bin` | 3,772 B | `a7b1aa1919c3f3273baa1e4a9ece71c620e0d755b9d9c197e49be74c4a790a44` |
| Harness & tests | — | `tools/research/qemu_wbi_media_flows.py`, `tests/test_qemu_wbi_media_flows.py`, `tools/research/qemu_media.py` (Python 3.15 + `pillow-13.0.0`) |

## Observations

### 1. Harness and Unit Verification (`15/15` PASS)

- `build_wbi_env` configures opt-in `EMOUNT_LENS=none`, `SUBMICRO_LENS_POWER=1`, `SD_UHS_U3=1`, `STILL_CAPTURE=1`, `LIVEVIEW_SOURCE=bars`, `ZMA1_STARTUP=1`, `ZMA1_JPEG_FILL=1`, `ZMA1_JPEG_DECODE=1`, `MOVIE_CODEC_HLE=1`, `REAR_CONTROLS=1`, `SHUTTER_EDGE_IRQ=1`, `EVSEL_LATE_US=500`, `CAMPIG_ENABLE_READBACK=1`, `SGC1_EVENT_A=1`, `WORK_DMA=1`, `DDRB_CONTROL=1`, `DFS_CONTROL=1`, `PERIPHERALS=1`, `CLKRST_MODEL=1`, `HDMI_PLUGGED=0`, and `-icount shift=0,sleep=on`, explicitly stripping `GATE_FORCE_PROBE` and `ENTRY_FORCE_PROBE`, with optional `data_dir` (`A6400_QEMU_DATA_DIR`) and `idt_cam` (`IDT_CAM`) overrides for captured-input hosts.
- `build_high_contrast_jpeg` emits a DCF 2.0-compliant baseline `SOF0` `YCbCr 4:2:2` (`H1V1=0x21`, `subsampling=1`, `optimize=False`, `progressive=False`, standard Annex K `DHT` lengths `31/181/31/181`) JPEG with `APP1` `Exif\x00\x00` immediately following `SOI` (no JFIF `APP0`). Note: the live packaged-input runs below predated this review fix and used Pillow's default `4:2:0` JFIF output; however, the `ObjCntMgr` `0x00011002` failure also occurred identically on blank SD cards (`DCF[0]`, no JPEG present) and during `Setup5 -> Format`.
- `tests.test_qemu_wbi_media_flows` (`6/6`) and `tests.test_qemu_media` (`9/9`) pass (`15/15`).

### 2. Live WBI Boot, SD Mount, and UI Navigation (`qemu-a6400/data/`)

- **Liveview & empty-slot Play:** `WbiQemuSession.wait_liveview()` reaches sequencer `step 42` (`0x0102`) with `306,809` nonblack pixels (`vph` `en144=0x1000233`, grayscale liveview bars + shooting HUD). Pressing `play` on an empty slot displays `"No memory card. Cannot play."` (`5,680` nonblack pixels) and pressing `play` again returns to liveview (`P  NO CARD`).
- **SD insertion & Linux/user-space visibility:** Hot-inserting a 4 GiB MBR+FAT32 SDHC image (`create_sdhc_fat32_image`) completes `[MMCD_IOCTL_MOUNT] END` (`mmca10: p1`, `mmca10p1` in `/proc/partitions`). In the guest Linux shell, `mount -t vfat /dev/mmca1 /mnt && ls -la /mnt/DCIM/100MSDCF && touch /mnt/test.txt && umount /mnt` succeeds (`VFAT_OK`). In `ulogio` fixed memory (`0x20098000`, `507,904 B` `pmemsave`), Linux user-space `im.elf` (`libmpr.so` `AVIMMGR` / `dfs_Core`) sees `DCIM/100MSDCF` (`DCF[1] ==bExist:[1]==`, `res->isAppStructureExist = [00000001]`) on seeded cards and `DCF[0]` on blank cards.
- **Menu defaults:** `Menu` navigation confirms `Camera 1` (`1/14`) `File Format` defaults to `RAW` (selectable to `RAW & JPEG` or `JPEG`), and `Setup5` (`5/7`) `Format` becomes enabled (white text) after SD mount. (The `10 s` Power Save timeout documented in `E0652` is from captured `Backup.bin`; `Setup2` Power Save was not directly inspected on the packaged `CX62600_UC2.bin`.)

### 3. Blocking `ObjCntMgr` `LOAD_EVT` Failure on Packaged Inputs

On `qemu-a6400/data/` runs where `ulogio` (`0x20098000`) was dumped and inspected — 4 GiB FAT32 hotplug seeded, 4 GiB FAT32 hotplug blank, 4 GiB FAT32 `-S` cold-insert at reset (where `VPH` also remained `en144=0x3000232` / `0` nonblack), and 64 MiB `mformat` FAT16 hotplug — `ObjCntMgr` (`im.elf` / `libObj.so`) fails `LOAD_EVT` after SD mount:

- `[COMMONDCFMSV] ChangeRecDir error` / `[MSV][MS1]dir non existance` (seeded card) or `[AVIMMGR][MS1]GetCurrentRecDirNo : GetCurrentDirId Error [25F1000A]` (blank card)
- `[ObjCntMgr][0x1000][ERROR] SendGpsCommand : [00000004]`
- `[ObjCntMgr][0x1000][ERROR] SendFsysCommand : [00011002]` (`0x89f40c` -> `0x8abe48` in `libObj.so`)
- `[ObjCntMgr][0x1000][ERROR] GetStillRecInfo() : Invalid`
- `[ObjCntMgr][0x1000][ERROR] Load Err = 0x` (`0x870756` in `libObj.so`)

Two additional flag-isolation runs on 4 GiB FAT32 hotplug (`STILL_CAPTURE=0`, `MOVIE_CODEC_HLE=0`, `SD_UHS_U3=0`; and `WORK_DMA=0`, `CLKRST_MODEL=0`) reproduced the same `PLAY -> 0` nonblack outcome (their `ulogio` buffers were not separately parsed).

Observed UI/device consequences on packaged inputs:
- `Playback1` menu items (`Protect`, `Rotate`, `Delete`, `Rating`, `Specify Printing`) remain grayed out, and pressing `play` with an inserted SD card blanks `vph` (`0` nonblack, `en144=0x1000232`) with `0` `ZMA1` calls.
- `Setup5 -> Format -> Enter` displays `"Formatting memory card..."` at 0% with `0` SD writes (4 GiB blank image SHA-256 `8f3436af3c8e8b61270096f4efe4129a27ced2d44f07b3f98fab0e01bab6d0b2` unchanged) and `[InfraStillPool][ERR]SequenceError MsgId : [0x00002011] State : [00000000]`.
- Simultaneous two-stage `shutter-half` + `shutter-full` (`Q_KEY_CODE_S` + `Q_KEY_CODE_SPC`) and `movie` (`Q_KEY_CODE_R`) produce `0` SD writes and `0` `[CAIF]`, `[ZMA]`, `[SFRS]`, or `[DVENC]` events.

This is consistent with [E0650](0650-qemu-virtual-media-gates.md), where packaged-updater WBI runs did not complete SD card initialization, whereas `ModelBrowser` #2 and SD writes (`Preparing Image Database File`) were only observed on **captured** inputs with `IDT_CAM`.

## Verification Commands

```bash
python3 -m unittest tests.test_qemu_wbi_media_flows tests.test_qemu_media -q
# -> Ran 15 tests - OK (Python 3.15 + pillow-13.0.0)
python3 -m tools.research.ci_check --summary
# -> PASS (6/6 checks)
```

## Assumptions, Boundaries, and Next Steps

- **Emulator-only scope:** No physical camera, physical SD card, or USB device was accessed. All temporary `4 GiB` `sd_*.img` test artifacts were removed after verification.
- **No captured inputs on host:** Captured `ILCE-6400` `emmc.img`, `setting.tar`, and matching `IDT_CAM` are not present on this host; `IDT_CAM` with `qemu-a6400/data/` is rejected by `qemu-a6400/run.sh`.
- **Next:** Either run `tools.research.qemu_wbi_media_flows all --data-dir <captured> --idt-cam <idt_cam.bin>` on a host with captured `ILCE-6400` inputs, or trace `SendFsysCommand` (`0x8abe48` in `libObj.so`) / `InfraFsys` in `im.elf` to resolve why `0x00011002` is returned on the packaged-updater eMMC layout.
