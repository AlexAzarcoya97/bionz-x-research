# E0805 — ILCE-7M3 4.04 in QEMU `sony-a7m3`: a hot-attached virtual SD card is admitted by the stock firmware as SLOT 1 (mount, image database, card writes); an SD-staged diagnostic runs from the guest shell; Mod Loader v2 and Open Gate are not ported to 4.04

Date: 2026-11-30. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package ([E0791](0791-qemu-peripherals-vmstate-five-devices.md) workflow). No
camera, USB device, physical SD card or service mode was involved. Starts from the live-view
snapshot configuration of [E0801](0801-ilce-7m3-power-off-capture-dfe-path-end-and-submicro-ram-access.md)
(`still-capture` + `movie-codec-hle`); the power-off topic of E0801 was not touched. Reuses the
removable-slot contract of [E0650](0650-qemu-virtual-media-gates.md) (MODEREAD bit 24, sub-micro
slot A byte 2 bit 4) and `create_sdhc_fat32_image`.

Labels: [C] confirmed by a run receipt, disassembly or probe, [I] inference, [A] assumption.

## 0. Short answer

- [C] **Card detect contract of 4.04.** `mcmn_drv.ko` (`ba016807…`) `mcmnd_core_getmmccddata`
  (`.text+0x6FC`) reads MISCREG `MODEREAD` `0xF2915010` **bit 24** for `MCMND_TARGET_MMC0` (0x20)
  and `RM1` (0x101), **bit 26** for `MMC1` (0x21) and `RM2` (0x102); `MMC2` (0x22) uses
  `mcmnd_core_getmmccddata_always_ok` (callback table `.rodata+0x0..0x8C`, names `.rodata+0x3E8`).
  `mmc_drv` reports slot 0 local bus, **slot 1 PCI bus** (the O2 Micro 1217:8520 reader), slots 2/3
  local. av-cam's sub-micro decoder (link mode 1, `0x63A90B90`) maps slot A byte 2 **bit 4 to media
  A** (`+0x1A` bit 1; bit 0 from byte 2 bit 0) and its twin (`0x63A90D54`) **bit 5 to media B**
  (`+0x1B` bit 1; bit 0 from byte 2 bit 1); with `cfg+0xA8 == 0` B is folded into A (`0x63A90E54`).
  The 7-byte front-media message goes to kernel queue `0x0028017C` (`0x63A90B0C`, literal
  `0x63A90B80`). The body's replayed powered frames carry slot A byte 2 = 0 (no media).
- [C] **Mount and admission.** With the opt-in `a6400-sd` slot on mmc0 (which drives bit 24 and
  slot A byte 2 bit 4) and a 4 GiB SDHC FAT32 image hot-attached 8 s after `loadvm`, the stock
  driver logs `[MMCD_IOCTL_MOUNT] START ID = 0` … `mmca10: p1` … `[MMCD_IOCTL_MOUNT] END`. The OSD
  replaces the blinking `NO CARD` with the **SLOT 1** media icon, shows `Accessing...` and
  `Preparing Image Database File. Please wait...`, and returns to the shooting screen. The
  firmware wrote `AVF_INFO/AVIN0001.{INT,BNP,INP}`, `AVF_INFO/PRV00001.BIN`,
  `PRIVATE/M4ROOT/{MEDIAPRO.XML,STATUS.BIN,CLIP,SUB,THMBNL,GENERAL}` (`systemKind="ILCE-7M3"`) and
  `PRIVATE/AVCHD/BDMV/…`; a pre-seeded `MODS/README.TXT` is untouched; `fsck_msdos -n` finds the
  volume consistent apart from the FSInfo free-cluster hint.
- [C] **Control.** Same snapshot without a card: `NO CARD` in 7 of 12 screendumps over 120 s
  (it blinks); with the card: 0 of 12, slot-1 icon instead.
- [C] **Guest view of the card.** `/dev/mmca` = block 250:10 (`mmca10`, whole card), `/dev/mmca1`
  = block 250:11 (`mmca10p1`, rdev `0xFA0B`), `/dev/mmca-char` 250:0. This is the node and rdev the
  Mod Loader v2 card reader (`tools/native_camera/mlv2/card_read.c`) already expects.
- [C] **SD-staged diagnostic.** A 165-byte read-only Thumb ELF (`write(1, …)`, `exit(0)`) stored as
  `MODS/HELLO.ELF` was copied by the guest root console with `busybox dd` from `/dev/mmca`
  (absolute sector 10400) into the only writable tmpfs, `/tmp_network`, run once
  (`HELLO-A7M3: diagnostic from sd.img MODS/, read-only, returning 0`, exit status 0) and deleted;
  the guest kept running until the scripted quit (no Oops/BUG). **This is not a mod load:** the
  stock firmware has no `/mods/` autoloader; SMOD v2 files are loaded by Mod Loader v2, which is not
  ported to this body (section 5).
- [C] **Open Gate.** The repository's Open Gate code (`tools/research/a6400_open_gate.py`,
  `mods/open_gate`, [E0720](0720-a6400-squeezed-open-gate-a7iii-port-mapping-and-unicorn-verification.md),
  [E0741](0741-open-gate-32-mode10-smod-v2.md)) is pinned to ILCE-6400 av-cam `dd8f8d0c…` (IMX284
  tables) and ILCE-6400A 1.01; every invariant it checks fails on 4.04 av-cam `e1b0f84e…`, whose
  imager class is `C_ImagerCtrl_IMX410E`. Nothing was built or run for 4.04.
- [I] The firmware's media A / SLOT 1 is the mmc0 slot (MODEREAD bit 24, RM1); media B / SLOT 2
  would be the PCI reader (MMC1, bit 26). The machine returns bit 26 as 0 (a present card) for the
  empty PCI slot; this did not prevent the SLOT 1 admission and was not changed.

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| QEMU | 11.1.3 + `emulators/qemu-a6400/qemu-overlay` at `fd2ca631`, binary `df635ee5…` (tree = overlay, no rebuild) |
| av-cam.bin (4.04, E0791 inputs) | `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7`, 18,449,784 bytes |
| mcmn_drv.ko (nflasha15 `/kmod`) | `ba016807e0678c8f6f46eabf2b7a0d196015138cafe3e9d5f5524c2579ffc220` |
| viewUnified2.so / libObj.so / libtestcmd.so | `f561a1e5…` / `1117453a…` / `2f90a952…` |
| Sub-micro frames | `submicro-frames-powered.bin` `86ced27a…` (E0792) |
| Base card | 4 GiB sparse SDHC FAT32, `create_sdhc_fat32_image(size_gib=4, cluster_kib=32, label A7M3_SD)`, `MODS/README.TXT`: `477c01c7…`; with `MODS/HELLO.ELF` (`ac5c476d…`, sector 10400): `bb7cc861…` |
| New tool | `python -m tools.research.qemu_media sd-attach --qmp … --image … --sha256 … --inputs … --run-dir …` |

Each run used its own APFS clone of the base card; the base images were never written.

## 2. Method

1. Snapshot with an empty slot: the run.sh options of E0801's run101 plus
   `QEMU_EXTRA=… -qmp unix:…,server,nowait -drive if=none,id=a6400-sd` (now `SD_SLOT=empty`), the
   scripted first-boot wizard, HMP `savevm wiz`. A writable raw block node makes `savevm`/`loadvm`
   fail ("does not support snapshots"), so the slot has no node at that point.
2. Resume with `-loadvm wiz`; at 8 s `sd-attach` validates the image (regular file, SHA-256, size,
   outside inputs and run directory), adds the raw node with `blockdev-add` and inserts it with
   `blockdev-insert-medium`.
3. Bursts of six screendumps (0.4 s apart) at 20, 60 and 120 s; guest console commands at 100 and
   150 s; quit at 200–230 s. Afterwards the card copy was attached read-only on the host.

## 3. Runs

| Run | Card | Result |
| --- | --- | --- |
| run112 | slot empty | wizard, `savevm wiz` (snapshot, 159 MiB VM state) |
| run113 | base clone | mount, image database creation, SLOT 1 icon; card SHA-256 after exit `8996740c…` (22 files) |
| run114 | none (control) | `NO CARD` 7/12, no `MMCD_IOCTL_MOUNT` |
| run115 | `HELLO.ELF` card | node listing above; diagnostic not run (console script bugs, see 6) |
| run116 | `HELLO.ELF` card | `dd: can't open '/tmp_bt/…': Read-only file system` |
| run117 | `HELLO.ELF` card | MBR/VBR read back from `/dev/mmca`, `/dev/mmca1`; diagnostic exit 0 |

## 4. Assumptions and limits

- [A] The `a6400-sd` slot model (standard QEMU SDHCI at `0xF0300000`, capabilities `0x016830B0`,
  vendor PHY regfile) stands in for the body's mmc0 host; the card is a standard QEMU `sd-card`.
- The orange slot-1 icon shows `-----` instead of a shots-remaining count after the database
  was created; the cause (pending free-space computation, or a warning) is not identified.
- No still or movie was captured to the card; playback was not tested.
- The SLOT 2 / PCI reader path (O2 Micro endpoint, bit 26, slot A byte 2 bit 5) has no card model.

## 5. Mod Loader v2 layout for 4.04 (static, partial)

Derived from the 4.04 libraries themselves by symbol tables and by matching the instruction
shapes the ILCE-6400 layout records (no other body's offsets are reused):

| Item | 4.04 | Status |
| --- | --- | --- |
| `set_root` hook | `viewUnified2.so+0x5828CA` (function `0x5828C8`): `mov r4,r0; add r7,sp,#0; cbz r1; add.w r3,r0,#0x18000; add.w r3,r3,#0x1AC; str r1,[r3]` | [C] same sequence as the ILCE-6400 site except immediates; the menu field moves from `+0x186AC` to `+0x181AC` |
| `refresh` hook | `0x582A20` | [I] same prologue shape (`push.w {r4-fp,lr}; sub sp; add r7,sp; mov r4,r0; add.w r0,r7,#…`), reads `+0x181AC` |
| `open_item` (`enterSelectedItem`) | — | open: the ILCE-6400 pre-prologue pattern does not occur; `+0x181B0` is written by `0x5828EA` and used at `0x582B80` |
| `setTextDirect` / `setMode` PLT | `0x158B48` / `0x15EFF8` | [C] `7847c046` veneers; JUMP_SLOT `0x8E3DD8` / `0x8E5B80` |
| libObj `Event::Event`, `EventManager::push`, `g_pEvtMgr` | `0x8629DD`, `0x863F89`, `0x13288B8` | [C] `.dynsym` |
| Shim cave | `libtestcmd.so+0x2800`, 2048 B | [C] file 0x2790 bytes, RX filesz 0x203C: zero fill inside the last RX page |
| 7th-tab rectangle prefix | `0x790DB4`, `0x790E34` | [C] the 48-byte prefix occurs exactly twice |
| `core.c` menu-structure offsets | — | open: the ILCE-6400 constants do not apply (`-0x500` shift seen at one field only) |

The macOS host has no ARM linker, so the loader, guard and SMOD v2 packer outputs were not built.

## 6. Failures kept

- run113's console checks were lost because the feed script was overwritten while bash was
  executing it; screendumps, the serial log and QMP were unaffected.
- run115: BusyBox has no `od`; partition-relative offsets were applied to the wrong nodes.
- run116: `/tmp_bt` is read-only in this guest (it is the ILCE-6400 mod-development tmpfs).

## 7. Repeatability and tests

- `tests/test_qemu_a7m3_sd_slot.py`: native qtest on `sony-a7m3` (empty slot reads bit 24 = 1 and
  exposes the mmc0 SDHCI; card at start reads bit 24 = 0; `sd-attach` over QMP after start flips
  bit 24 to 0) and firmware-contract checks of `mcmn_drv.ko` and av-cam (skipped without the
  private inputs). `tests/test_qemu_media_sd_attach.py`: `sd-attach` request order, hash refusal
  before any QMP request, refusal of an existing node and of a card inside the run directory.
- `run.sh`: `SD_SLOT=empty` adds the slot without a node; any other value is refused.

## 8. Next boundary

1. Shots-remaining `-----` on the admitted card; a still capture and playback onto the card.
2. Mod Loader v2 for 4.04: resolve `open_item`, the `core.c` structure offsets and an ARM link
   step; then install the shim/core in the QEMU guest and load a read-only SMOD v2 diagnostic
   from the card through `card_read` (`/dev/mmca1`, 250:11).
3. Open Gate for 4.04: map the IMX410E readout tables (mode→column table, register lists, FE
   records, timing tables, runtime copies) in 4.04 av-cam before any patch table exists.
