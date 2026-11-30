# E0794 — ILCE-7M3 4.04 in QEMU `sony-a7m3`: the first-boot wizard completes to the P shooting screen; MENU, PLAY, left and right work

Date: 2026-11-29. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Follows
[E0793](0793-ilce-7m3-first-boot-language-menu-and-rear-keys.md) and resolves C921.

Labels: [C] confirmed by a run receipt or disassembly, [I] inference, [A] assumption.

## 0. Short answer

1. **The stock first-boot wizard runs to the end [C].** With the E0793 configuration, HMP
   `sendkey` alone drives the firmware's own screens: `Language` (English) → `Privacy Notice`
   (`I understand`) → `Set Area/Date/Time.` → `Area Setting` (world map, default
   `New York/Bogota`) → `Date/Time Setup` → `Date/Time` editor → a PlayMemories information
   screen (`OK`) → `There is the latest software version. Body: ILCE-7M3` (`OK`) → the
   **shooting screen**: mode `P`, blinking `NO CARD`, SteadyShot `OFF` icon. Reproduced in 6/6
   boots (run34 by hand, run35–run39 and run41 by a fixed key script).
2. **More rear keys work on this body [C].** `left` and `right` move the area selection (one
   zone per 150 ms press); MENU (host `m`) opens the stock menu on `Quality/Image Size1` (page
   1/14, `File Format RAW`, `JPEG Image Size S: 6.0M`); PLAY (host `p`) shows
   `No memory card inserted. Slot 1`. MENU and PLAY are sub-micro slot-A bits in the a6400
   model (E0573), so the a7 III uses the same bits [I].
3. **A 1 s host hold auto-repeats on value screens [C].** `sendkey right 1000` moved the area
   from GMT −5.0 to +4.5; `sendkey left 150` moves one zone. E0793 step s3 is very likely the
   same repeat [I].
4. **The live-view (YUV) layer never starts on the shooting screen [C].** VPH channel 51 keeps
   base `0x00000000` (`[VPH] YUV layer still off at vsync 3600`), while the OSD (channel 53)
   draws the shooting screen. Follow-up in [E0795](0795-ilce-7m3-live-view-prerequisites-dfe-lp-idt-thermistor.md).

No code changes in this record.

## 1. Inputs and command

As E0793 (`--body ilce_7m3` inputs, powered frames `86ced27a…`), with `REAR_CONTROLS=1`,
`TIMEOUT=900..1800` and the HMP monitor socket. Repository: `main` `14eada64` plus the
E0792/E0793 change.

```sh
MACHINE_NAME=sony-a7m3 A6400_PACKAGED_DATA_DIR=<inputs> RUN_DIR=<new dir> ULOGIO= \
CRCDC_MODEL=1 PCIE_LINKUP=1 PCIE_ROOTPORT=1 PCIE_CARD_READER=1 FE_DMAC_POLL=1 DFE_DDR_READY=1 \
REAR_CONTROLS=1 SUBMICRO_FRAMES=<inputs>/submicro-frames-powered.bin \
SUBMICRO_FRAMES_SHA=86ced27ae9e46797c3e7e385c515110586d21c32160a5d4118d1f45eef16037e \
TIMEOUT=1800 QEMU_EXTRA="-icount shift=0,sleep=on -monitor unix:<sock>,server,nowait" bash run.sh
```

Observers: HMP `sendkey`, `screendump` and `pmemsave` only (no gdb, no single-stepping).

## 2. Key sequence (run34, from about 150 s of wall time)

| screen | keys (hold) | next screen |
| --- | --- | --- |
| `Language`, English highlighted | enter (1000 ms) | `Privacy Notice` |
| `Privacy Notice` | enter | `Set Area/Date/Time.` (`Enter` / `Cancel`) |
| `Set Area/Date/Time.` | enter | `Area Setting`, `New York/Bogota`, `GMT -5.0`, `JAN-01-2018 00:00 AM` |
| `Area Setting` | right (1000 ms) | `Kabul`, `GMT +4.5` (auto-repeat) |
| | left (150 ms) | `Abu Dhabi/Baku`, `GMT +4.0` |
| | left × 5 (150 ms) | `Lisbon/London`, `GMT +0.0` |
| | enter | `Date/Time Setup`: Daylight Savings Off, Date/Time Not set, Date Format M (English)-D-Y |
| `Date/Time Setup` | down, enter | `Date/Time` editor `JAN - 1 - 2018 12 : 00 AM` |
| editor | down × 2, right, down × 3, right, up × 8 | `NOV - 28 - 2026` (day wraps 1 → 30 → 29 → 28 in a 30-day month) |
| | left, up | `NOV - 29 - 2026` |
| | enter, down × 2, enter | PlayMemories information screen |
| PlayMemories | enter | `There is the latest software version.` `Body: ILCE-7M3` `Ver. 0.00` |
| version notice | down, enter | shooting screen `P`, `NO CARD`, SteadyShot `OFF` |

Then MENU (`m`), MENU again, PLAY (`p`), PLAY again. After the second PLAY the visible OSD
buffer stayed transparent for at least 30 s (buffer `0x22A80000` all zero, `0x22B16000` still
holding the playback notice) [C]; why was not investigated.

The scripted runs keep the default area, set `NOV-29-2026` with two day steps, and press the
same confirmations; all reached the shooting screen.

## 3. Observations

- Settings do not persist between boots: each run uses a fresh qcow2 overlay of the packaged
  eMMC image, so the factory-default `/setting` brings the wizard back every time [C].
- `Ver. 0.00` on the version notice: the value is not taken from any modelled input [I]; its
  source was not traced.
- The menu's default `File Format RAW` / `S: 6.0M` comes from the packaged Backup defaults [I].
- ulogio `LOGB` on the shooting screen (run34): `[IDT]: IDT : Init NG : address = 20152000`,
  `pollingWait_Denali_060 : polling timeout. ID=1`, `HS_Root#3 wait timeout`, about ten
  `Error : GetImagerTemperature`, and about 250 `int_BONOBO_* jitter NG` lines (see E0795).

## 4. Assumptions and limits

- [A] The host keys map to a7 III controls through the a6400 `rear-controls` model; left,
  right, MENU and PLAY are now exercised on this body, Fn and C2/Delete still are not.
- Screens and LOGB come from emulator runs only; no camera comparison.
- Screenshots of the stock UI are kept outside the repository.
- Next boundary: the live-view (YUV) path on the shooting screen (E0795).
