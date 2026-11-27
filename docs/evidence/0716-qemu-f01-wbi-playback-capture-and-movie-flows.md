# E0716 — QEMU `sony-a6400` WBI Media Flow Runner, Unit Verification, and Packaged-Input `ObjCntMgr` `LOAD_EVT` Boundary

```text
ID: E0716
Date: 2026-11-26
Claim: Adds the interactive WBI playback, still-capture/reopen, and movie-recording harness (tools/research/qemu_wbi_media_flows.py) and its unit tests (tests/test_qemu_wbi_media_flows.py), and qualifies live QEMU v11.1.3 runs against the repository's packaged-updater ILCE-6400 2.00 inputs (qemu-a6400/data/): full WBI boot reaches step 42 (0x0102) with liveview color bars + OSD, empty-slot Play, Menu navigation (Camera 1 File Format RAW->JPEG, Playback1, Setup1..5), Linux vfat mount/read/write on /dev/mmca1, and AVIMMGR DCIM detection (DCF[1]), but ObjCntMgr (libObj.so) fails LOAD_EVT with SendFsysCommand : [00011002] / Load Err = 0x across all tested SD/flag combinations, blocking stock Play decode, Setup5 Format, still shutter, and movie recording on packaged inputs.
Status: blocked-on-packaged-inputs (14/14 unit tests in tests.test_qemu_wbi_media_flows + tests.test_qemu_media PASS with pillow-13.0.0; live WBI media flows blocked at ObjCntMgr LOAD_EVT 0x00011002 on qemu-a6400/data/)
```

## Input and Tool Identities

| Artifact / Tool | Details |
| --- | --- |
| Harness & tests | `tools/research/qemu_wbi_media_flows.py`, `tests/test_qemu_wbi_media_flows.py`, `tools/research/qemu_media.py` |
| Python runtime | `/Library/Frameworks/Python.framework/Versions/3.15/bin/python3` (`pillow-13.0.0`) |
| Guest inputs | `qemu-a6400/data/` (`manifest.json`: `"source": "packaged updater"`, `ILCE-6400` 2.00 `emmc.img`, `av-cam.bin`, `nflasha3-Image`, `nflasha3-initrd`, `setting.tar` with `1,148,036 B` `Backup.bin`) |
| `ULOGIO` | Staged `ulogio-a6400-wbi.bin` (`3,772 B`) |
| Emulator binary | `/Users/taylptrsn/sony-a6400-qemu-11.1.3/build/qemu-system-arm` |

## Observations

### 1. Harness and Unit Verification (`14/14` PASS)

- `build_wbi_env` configures opt-in `EMOUNT_LENS=none`, `SUBMICRO_LENS_POWER=1`, `SD_UHS_U3=1`, `STILL_CAPTURE=1`, `LIVEVIEW_SOURCE=bars`, `ZMA1_STARTUP=1`, `ZMA1_JPEG_FILL=1`, `ZMA1_JPEG_DECODE=1`, `MOVIE_CODEC_HLE=1`, `REAR_CONTROLS=1`, `SHUTTER_EDGE_IRQ=1`, `EVSEL_LATE_US=500`, `CAMPIG_ENABLE_READBACK=1`, `SGC1_EVENT_A=1`, `WORK_DMA=1`, `DDRB_CONTROL=1`, `DFS_CONTROL=1`, `PERIPHERALS=1`, `CLKRST_MODEL=1`, `HDMI_PLUGGED=0`, and `-icount shift=0,sleep=on` without `GATE_FORCE_PROBE` or `ENTRY_FORCE_PROBE`.
- `build_high_contrast_jpeg` builds a baseline `SOF0` `4:2:2` (`subsampling=1`, `qtables='web_low'`, `optimize=False`, `progressive=False`) `640×480` JPEG matching `av-cam.bin` `dgis_jpeg_header_parse` (`E0715`).
- `tests.test_qemu_wbi_media_flows` (`5/5`) and `tests.test_qemu_media` (`9/9`) pass after installing `pillow-13.0.0`.

### 2. Live WBI Boot, SD Mount, and UI Navigation (`qemu-a6400/data/`)

- **Liveview & empty-slot Play:** `WbiQemuSession.wait_liveview()` reaches sequencer `step 42` (`0x0102`) with `306,809` nonblack pixels (`vph` `en144=0x1000233`, grayscale liveview bars + shooting HUD). Pressing `play` on an empty slot displays `"No memory card. Cannot play."` (`5,680` nonblack pixels) and pressing `play` again returns to liveview (`P  NO CARD`).
- **SD insertion & Linux/RTOS visibility:** Hot-inserting a 4 GiB MBR+FAT32 SDHC image (`create_sdhc_fat32_image`) completes `[MMCD_IOCTL_MOUNT] END` (`mmca10: p1`, `mmca10p1` in `/proc/partitions`). In the guest Linux shell, `mount -t vfat /dev/mmca1 /mnt && ls -la /mnt/DCIM/100MSDCF && touch /mnt/test.txt && umount /mnt` succeeds (`VFAT_OK`). On the RTOS/middleware side (`ulogio` fixed area `0x20098000`, `507,904 B` `pmemsave`), `AVIMMGR` sees `DCIM/100MSDCF` (`DCF[1] ==bExist:[1]==`, `res->isAppStructureExist = [00000001]`) on seeded cards and `DCF[0]` on blank cards.
- **Menu & Backup defaults:** `Menu` navigation confirms `Camera 1` (`1/14`) `File Format` defaults to `RAW` (selectable to `RAW & JPEG` or `JPEG`), and `Setup5` (`5/7`) `Format` becomes enabled (white text) after SD mount. Captured/packaged `Backup.bin` retains the `10 s` Power Save timeout (`E0652`).

### 3. Blocking `ObjCntMgr` `LOAD_EVT` Failure on Packaged Inputs

Across all tested live WBI configurations on `qemu-a6400/data/` — 4 GiB FAT32 (`create_sdhc_fat32_image`), 64 MiB FAT16 (`mformat`), hotplug after `wait_liveview()`, `-S` cold-insert at reset (which also kept `VPH en144=0x3000232` / `0` nonblack), `STILL_CAPTURE=0/1`, `MOVIE_CODEC_HLE=0/1`, `SD_UHS_U3=0/1`, `WORK_DMA=0/1`, and `CLKRST_MODEL=0/1` — `ObjCntMgr` (`im.elf` / `libObj.so`) fails `LOAD_EVT` after SD mount:

- `[COMMONDCFMSV] ChangeRecDir error` / `[MSV][MS1]dir non existance` (seeded card) or `[AVIMMGR][MS1]GetCurrentRecDirNo : GetCurrentDirId Error [25F1000A]` (blank card)
- `[ObjCntMgr][0x1000][ERROR] SendGpsCommand : [00000004]`
- `[ObjCntMgr][0x1000][ERROR] SendFsysCommand : [00011002]` (`0x89f40c` -> `0x8abe48` in `libObj.so`)
- `[ObjCntMgr][0x1000][ERROR] GetStillRecInfo() : Invalid`
- `[ObjCntMgr][0x1000][ERROR] Load Err = 0x` (`0x870756` in `libObj.so`)

Observed consequences:
- `Playback1` menu items (`Protect`, `Rotate`, `Delete`, `Rating`, `Specify Printing`) remain grayed out, and pressing `play` with an inserted SD card blanks `vph` (`0` nonblack, `en144=0x1000232`) with `0` `ZMA1` calls.
- `Setup5 -> Format -> Enter` displays `"Formatting memory card..."` at 0% with `0` SD writes (4 GiB `sd_diag.img` SHA-256 `8f3436af3c8e8b61270096f4efe4129a27ced2d44f07b3f98fab0e01bab6d0b2` unchanged) and `[InfraStillPool][ERR]SequenceError MsgId : [0x00002011] State : [00000000]`.
- Simultaneous `shutter-half` + `shutter-full` (`Q_KEY_CODE_S` + `Q_KEY_CODE_SPC`) and `movie` (`Q_KEY_CODE_R`) produce `0` SD writes and `0` `[CAIF]`, `[ZMA]`, `[SFRS]`, or `[DVENC]` events.

This is consistent with [E0650](0650-qemu-virtual-media-gates.md), where packaged-updater WBI runs did not complete SD card initialization, whereas `ModelBrowser` #2 and SD writes (`Preparing Image Database File`) were only observed on **captured** inputs with `IDT_CAM`.

## Verification Commands

```bash
/Library/Frameworks/Python.framework/Versions/3.15/bin/python3 -m unittest \
  tests.test_qemu_wbi_media_flows tests.test_qemu_media -q
# -> Ran 14 tests in 0.797s - OK
```

## Assumptions, Boundaries, and Next Steps

- **Emulator-only scope:** No physical camera, physical SD card, or USB device was accessed. All temporary `4 GiB` `sd_*.img` test artifacts were removed after verification.
- **No captured inputs on host:** Captured `ILCE-6400` `emmc.img`, `setting.tar`, and matching `IDT_CAM` are not present on this host; `IDT_CAM` with `qemu-a6400/data/` is rejected by `qemu-a6400/run.sh`.
- **Next:** Either run `tools.research.qemu_wbi_media_flows all` on a host with captured `ILCE-6400` inputs (`IDT_CAM` + captured `emmc.img`/`setting.tar`), or trace `SendFsysCommand` (`0x8abe48` in `libObj.so`) / `InfraFsys` in `im.elf` to resolve why `0x00011002` is returned on the packaged-updater eMMC layout.
