# E9284 - ILCE-6700 removable SD slot (`/nondev/rm2`): static assessment, contract and plan

Status: **assessment and plan only.** No QEMU run, no machine or test edit, no camera, USB, SD
hardware or `/dev/mem` access, no write to any firmware input or capture. Scope: gap survey
item 3.2 (`artifacts/a6700-boot/analysis/a6700-simulator-gap-survey.md`) and the eMMC identity
item 4.2. Labels: **[O]** observed in a local artifact or source, **[I]** inferred from [O],
**[A]** a stand-in or assumption the simulator would add, **[U]** unknown.

## 1. Inputs (SHA-256 measured for this record)

| Input | SHA-256 | Note |
| --- | --- | --- |
| `artifacts/a6700-boot/cxd90057.dtb` (16,875 B) | `c5735ad9c6da8c48fb24eeee0bb743d07c486a47d5db19bef13b5eaea24ad280` | matches `emulators/qemu-a6700/README.md` |
| `artifacts/a6700-boot/vmlinux.bin` (6,610,952 B measured) | `bf878384f09ac2fc7ca5cd673e7ededb803a214f3fb410e19102ce575d6b16da` | hash matches the README row, but the README lists 7,008,256 B; the size statement there is inconsistent with the file. Not edited here. |
| `emulators/qemu-a6700/hw/arm/sony-a6700.c` | `ac96e208b9d21c4caafcb1a8dd109b588be8dfbdf3326dc01656bedc98b3ab3c` | machine source |
| `artifacts/a6700-boot/analysis/run-applog-13/uart0.log` | `258fff02099c2f2edb29915da584c584230a83b29fc00ef139c553ac5e15b357` | `eMMC` lines 168-173, refresh errors 216-217, `rm2` line 561 |
| `artifacts/a6700-boot/analysis/usr_full/lib/libInfraMediaCommon.so` | `dafaaf1680bd066b083b6b14ef0d650bc99721b1664a20578df97e74346dd1eb` | `/nondev/rm1..3` name table |
| `artifacts/a6700-boot/analysis/usr_full/kmod/mmc_drv.ko` | `84383a1724cad33670ccce45300b7751042f180d07bb70460ec26ff1c6507fa4` | generic SDHCI-style host driver |
| `artifacts/a6700-boot/analysis/removable_sd_static_check.py` (git-ignored) | `bff530444f00ebf8c5b4ed19416bc89056eaea8d89b7941d18802056b37273f4` | re-derives §2 facts, fail-closed |
| QEMU 10.0.0 `hw/sd/sd.c` (`~/qemu-a6700-build/qemu-10.0.0`) | not hashed | eMMC/SD CID generator and presence logic |

## 2. Findings

### 2.1 Device tree: one storage node, no address [O]

`fdtdump` of the DTB lists exactly one storage-related node: `emmc0 { compatible = "arasan,sdhci"; }`.
It has **no `reg` and no `interrupts`**. There is no `mmc0`, `mmc1`, `mmc2` or second SDHCI node.
The machine's SDHCI base and IRQ therefore do not come from the DTB. (The sister ILCE-6400 DT has
such nodes; that is a different SoC, CXD90045, and is not used as a DT source here.)

### 2.2 Kernel `udif` device table gives the MMC bases and IRQs [O]

The kernel carries a 152-byte-stride `udif` device record array. Each record holds the device
name inline at `+0x00` and `+0x28`, base at `+0x08`, size at `+0x10`, and the GIC IRQ at `+0x38`.
Decoded from `vmlinux.bin` (the static check asserts each value):

| Name | File offset | Base | Size | IRQ (GIC) | SPI (IRQ-32) | Role |
| --- | --- | --- | --- | --- | --- | --- |
| `ms` | `0x63FA00` | `0xF10D1000` | `0x1000` | 220 | 188 | Memory Stick (`ms_drv.ko`) [O]/[I] |
| `emmc0` | `0x63FA98` | `0xF10D6000` | `0x2000` | 208 | 176 | eMMC, already modelled [O] |
| `mmc0` | `0x63FB30` | `0xF10D2000` | `0x2000` | 212 | 180 | removable SD slot candidate [I] |
| `mmc1` | `0x63FBC8` | `0xF10D4000` | `0x2000` | 214 | 182 | SDIO candidate (WiFi, `mmcioWrapper.ko`) [I] |
| `mmc2` | `0x63FC60` | `0xF10D8000` | `0x2000` | 210 | 178 | unknown [U] |

The spans are disjoint and tile `0xF10D1000..0xF10D9FFF`. The `emmc0` row agrees with the existing
machine wiring (`0xF10D6000`, SPI 176, `sony-a6700.c` ~11096-11186). The kernel command line
includes `udif.perr_enable=0`, so `udif` is the device framework in use [O].

Reading `mmc0` as the removable slot follows from the sister body's naming, where `mmc0` is the SD
slot, `mmc1` the SDIO port and `emmc0` the internal eMMC (E0650 table, E0410). That analogy is [I];
the a6700 record itself carries no role label [U].

### 2.3 Boot evidence: no second MMC IRQ is ever requested [O]

- `/proc/interrupts` snapshots in the stored a6700 artifacts list `208 ... emmc0` (thousands of
  counts) and `220 ... ms` (in 100 files). A grep over all stored `*.txt` and `*.log` artifacts finds
  no row for IRQ 210, 212 or 214. Absence in `/proc/interrupts` means no handler was requested; it is not proof that the
  driver never probes the slot [I].
- `[UDTR_MEDIA] Media DevicePath=[/nondev/rm2]` appears 144 times across stored UART logs
  (`run-applog-13/uart0.log:561`). The application asks for removable media 2 and gets nothing.
- The kernel line `eMMC: 4096MiB, Unknown QEMU!! (rev 0x01, date 0x29, serial 0xdeadbeef)`
  (`uart0.log:173`) and the refresh errors at `uart0.log:216-217` (see 2.6) are the eMMC facts.

### 2.4 Driver modules [O]/[I]

- `usr_full/kmod/mmc_drv.ko` exports the SDHCI-style accessor set (`mmc_hw_set_adma`,
  `mmc_hw_sw_reset`, `mmc_hw_set_volt`, `mmc_hw_supply_bus_power`, `mmc_hw_exec_tuning`, ...).
  That is the generic removable-slot host driver [I]. It also has `mmc_pci_*` symbols whose meaning
  is unresolved [U].
- `initrd_x/kmod/emmc.ko` has `sdhci_emmc_*` and `emmc_*` symbols. A literal-pool scan finds no
  `0xF10D6000` or `0xF10D` high-half `MOVK` in it, so the eMMC base is not built into the module
  and comes from the kernel's `udif` table at run time [I].
- `usr_full/kmod/mmcioWrapper.ko` exposes `request_cmd52`, `enable_sdio_irq` and `mmcio_mount`,
  an SDIO wrapper [O]. Its role as the WiFi port is [I].

### 2.5 The `rm` name space is not yet mapped to a device [U]

`libInfraMediaCommon.so` (and `libmpr.so`) carry `/nondev/rm1`, `/nondev/rm2`, `/nondev/rm3`
next to the `/dev/mmca`, `/dev/mmcb`, `/dev/mmcc`, `/dev/mmcad`, `/dev/mmcbd`, `/dev/mmccd` and
`/dev/ms` names, plus the lookup functions `mcmn_log_getdevicepathfromid` and
`g_mcmn_log_nondevname2id`. The string order alone does not fix the mapping. Which of `ms`,
`mmc0`, `mmc2` (or another `mmc*`) backs `rm2` is **[U]**. That is the first static item in the
plan.

### 2.6 eMMC identity (gap 4.2): the QEMU card CID is a fixed fake [O]

- QEMU `emmc_set_cid()` (`hw/sd/sd.c:459-474`) writes constants: `MID 0xaa` (`sd.c:434`), OID `"XY"`,
  PNM `"QEMU!"`, PRV `0x01`, **PSN `0xdeadbeef`** (`sd.c:471`), and MDT 2006-02 (`sd.c:438-439`).
  The boot log's `serial 0xdeadbeef` is this value.
- The refresh error at `uart0.log:216` prints the 16 bytes
  `15 01 00 34 46 54 45 34 52 01 46 53 c0 25 4c 01`. Reading them with the eMMC CID layout of
  `emmc_set_cid` gives MID `0x15`, CBX `0x01`, OID `0x00`, PNM `"4FTE4R"`, PRV `0x01`,
  PSN `0x4653C025`, MDT byte `0x4C` [I]. These values are not the QEMU constants.
- **Layout is unresolved.** The static check computes CRC-7 (QEMU `sd_crc7`) over bytes 0..14 and gets
  `0xC9`; the stored last byte is `0x01`. Reversed and per-word byte orders also fail. So the 16 bytes
  are not a raw CID with a standard CRC-7 in that order. The check reports this as `OPEN`, not
  `PASS` [O]/[U].
- The refresh context is stored in files on `/setting`, `/log` and `/usr`, not at partition
  starts (per `emmc-zero-write-rootcause.md`, which also refutes a write-timing link) [I].
- The second message, `Refresh context cannot be used on different devices` (`uart0.log:217`),
  points to a context keyed to the device identity [I].

### 2.7 Machine wiring today [O]

- One `generic-sdhci` at `0xF10D6000`, `sysbus_connect_irq` to `qdev_get_gpio_in(gic, 176)`,
  `dma` view shared with the PL330s, `capareg 0x156CC8B0`, `adma64-16byte` (`sony-a6700.c:11096-11186`).
- One `IF_SD` drive, `drive_get(IF_SD, 0, 0)`, attached as an `emmc` card with `ext-csd-rev 8` and
  `boot-config 0x08`. The launcher uses `-drive "if=sd,format=raw,file=$E"`
  (`run_first_boot.sh:24`), so the card is index 0.
- Nothing maps `0xF10D1000`, `0xF10D2000`, `0xF10D4000` or `0xF10D8000`, and no SPI 178-182 is
  wired. A second SDHCI at `0xF10D2000` therefore has no collision inside the current machine
  [O].
- Card presence in QEMU: `sdhci_set_inserted` takes the card's `sdbus_get_inserted`
  (`hw/sd/sdhci.c:246-250, 304`); an SD card reports inserted iff its block backend is inserted
  (`hw/sd/sd.c:863-890`). A card given a drive is therefore present; a card without one is absent
  [O] (QEMU semantics).

### 2.8 Fixture tooling exists [O]

`tools/research/qemu_media.py::create_sdhc_fat32_image(path, *, size_gib=4, files=...)` builds a
deterministic sparse MBR + FAT32 image (SDHC, >2 GiB) and writes nested `files` entries (paths are
split on `/`). That covers `DCIM/100MSDCF/...` without new code. The same module already drives the
ILCE-6400 WBI media flows (E0785). Whether it sets volume contents the camera's `AVF_INFO` check needs
is [U].

## 3. Classification summary

| Item | Label |
| --- | --- |
| DT has one storage node and no address | [O] |
| udif table: `emmc0`/`mmc0`/`mmc1`/`mmc2`/`ms` bases and IRQs | [O] |
| `mmc0` = removable SD slot | [I] (sister-body naming) |
| `rm2` maps to `mmc0`, `mmc2` or `ms` | [U] |
| No second MMC IRQ requested in any stored boot | [O] |
| Slot presence via SDHCI `PRESENT_STATE` or a GPIO/status bit | [U] (sister body used a separate status bit) |
| Logged 16-byte refresh CID = the card identity | [I] (layout and CRC unresolved) |
| QEMU fixed CID `0xaa`/`"QEMU!"`/`0xdeadbeef` is the gap 4.2 cause | [O] |
| Slot capabilities (`capareg`, voltage, UHS) | [U] |
| `drive_get(IF_SD, 0, 1)` gives a second card via `-drive if=sd,index=1` | [A] (to verify in QEMU source) |

## 4. Contract (simulator, opt-in, fail-closed)

All items are opt-in. The default machine (`-M sony-a6700` with no properties and one card at index 0)
must keep today's behaviour and baseline logs.

**C1 Removable SDHCI (`sd-slot=on`, default off).** A second `generic-sdhci` at `0xF10D2000`
(size `0x2000`), IRQ 212 wired as `qdev_get_gpio_in(gic, 180)`. Base and IRQ are [O] from the udif
table; the role "removable SD" is [I]. Off means no mapping, so the window stays unimplemented and
reads zero, as now.

**C2 DMA and capabilities.** Same `dma` view as the eMMC SDHCI. `capareg` starts as a [A] copy of the
eMMC value (`0x156CC8B0`); the real slot value and UHS support are [U] and must be measured from the
kernel's `mmc_drv` reads before being claimed.

**C3 Card backend.** A `TYPE_SD_CARD` (not `emmc`) on the slot's `sd-bus`, backed by
`-drive if=sd,index=1,format=raw,readonly=on,file=<fixture>`. [A]: `index=1` maps to
`drive_get(IF_SD, 0, 1)`; verify in QEMU source before use. No drive means no card: presence bit 16 stays 0
and nothing claims success.

**C4 Presence.** Presence follows the backend (QEMU `sd.c:863-890`). Whether the camera's detect
path reads SDHCI `PRESENT_STATE` or a GPIO is [U]; the static check does not decide it.

**C5 eMMC identity (gap 4.2).** An opt-in `cid` property (16 bytes) on the `emmc` card, applied in
`emmc_set_cid()` instead of the constants when set. Default: unchanged. The value is the logged 16
bytes **[A] as a stand-in only**, and must not be used until the CID layout is resolved (M1b).
`0xdeadbeef` stays the default.

**C6 Fixture (host-generated, never a capture).** `artifacts/tests/a6700-sd-fixture/card-4g.img`
built by `create_sdhc_fat32_image(..., size_gib=4, files={"DCIM/100MSDCF/DSC00001.JPG": <synthetic
JPEG from the host>})`. The JPEG is generated on the host (no camera data). Its SHA-256 is recorded
at build time. `AVF_INFO` content is [U]; add placeholders only after the app's check is known.
Output stays under `artifacts/tests/` (repo rule). The file is never written by a run: the drive is
`readonly=on`.

**C7 Guest-visible acceptance (simulator, not a camera claim).** All four must hold in one
observer-free run:

1. `/proc/interrupts` (guest shell `cat /proc/interrupts`) shows a row `212 ... mmc0` (or the
   mapped name) with a nonzero count after card insertion.
2. The guest shell finds the card's partition node (name [U]) and
   `mount -t vfat <node>1 /mnt && ls /mnt/DCIM` lists `100MSDCF`.
3. `uart0.log` has no `nobody cared` for IRQ 212.
4. `[UDTR_MEDIA] Media DevicePath=[/nondev/<rm>]` names a device with a card (the `rm` mapping is
   M1a).

With the CID fix (C5), `uart0.log` also has no `Invalid refresh context CID` and no
`different devices` line, and the image hashes are unchanged.

## 5. Plan (milestones and observer-free acceptance)

Each milestone is independent and fail-closed. Boot-stop claims use `tools.research.a6700_run`
(observer-free), not gdb.

| Milestone | Work | Acceptance (observer-free) |
| --- | --- | --- |
| **M0** (done) | This record and `removable_sd_static_check.py` | check exits 0; `OPEN` only for the CID layout |
| **M1a** static | Decode `mcmn_log_getdevicepathfromid` and `g_mcmn_log_nondevname2id` in `libInfraMediaCommon.so` (REA/Ghidra, `tools.research.rea_wsl_batch`) to map `rm1..3` to a device ID | table row: `rm2` -> one udif device, or `unresolved` with the blocking call |
| **M1b** static | Find the CID source in `emmc.ko` (`emmc_seq_refresh_set_ctx`, the compare and the CRC/field reads) | the CID check changes from `OPEN` to `PASS` (exact layout), or the item is closed as "not a CID" |
| **M2** QEMU, default off | Add the `cid` property (new idempotent patch `patch_sd_emmc_cid.py`, same style as `patch_sd_emmc.py`) and the opt-in machine property | default boot: uart diff vs `run-applog-13` only timestamps; with `cid` set: no `Invalid refresh context CID` |
| **M3** QEMU, default off | Second SDHCI at `0xF10D2000` / SPI 180 behind `sd-slot=on`, no card | default: no `0xF10D2000` access in `-d unimp`; slot on, no drive: presence bit 16 reads 0, IRQ 212 never raised |
| **M4** QEMU, fixture | `-drive if=sd,index=1,readonly=on,file=artifacts/tests/a6700-sd-fixture/card-4g.img`; guest mount | C7 items 1-3 hold; fixture SHA unchanged after the run |
| **M5** app | `rm2` resolves to the card (C7-4); the app's DCIM check (`DCF` exists) | app log shows the card's `DCIM`; stills/PTP export stays out of scope |

Out of scope for this plan: stills capture, PTP/UVC, the DWC3 link (E9283), and any change to the
default machine.

## 6. Fail-closed rules

- No real capture, firmware input or emmc image is written. Runs use a qcow2 overlay or a copy
  (as `emmc-zero-write-rootcause.md` already requires). The card is `readonly=on`.
- The card image is host-generated and lives under `artifacts/tests/`. A host block device, `E:\`,
  or any physical SD path is never a drive input.
- No SD hardware, no `/dev/mem`, no USB, no camera. A missing card reads as absent, not as success.
- The slot and the CID are opt-in properties; the default machine and its baseline logs stay as they are.
- A pass on C7 with the synthetic card is simulator evidence only. It says nothing about the
  camera's SD behaviour.

## 7. Open questions

1. **`rm2` mapping** (M1a): which of `ms` (IRQ 220), `mmc0` (212), `mmc2` (210) backs
   `/nondev/rm2`. The `ms` IRQ is already live in the boot, so the Memory Stick path is a real
   candidate.
2. **Presence mechanism**: SDHCI `PRESENT_STATE` bit 16 or a GPIO/status register (the sister body
   used a separate status bit).
3. **CID layout** (M1b): why the logged 16 bytes do not satisfy the CRC-7 check, and which bytes the
   kernel reads as PSN and MDT.
4. **Slot capabilities**: `capareg`, the bus voltage and UHS support the kernel expects from the slot.
5. **Registration**: whether `mmc0`/`mmc1`/`mmc2` get requested at all on a camera with a card
   (no stored boot requests them; absence is only a sign).
6. **DT**: current evidence says the kernel's `udif` table supplies the MMC bases, so the DT needs no
   new node. This is [O] for the table, but no run shows whether a DT lookup also happens. Do not add
   a DT node without a run that needs it; if one is added it is an [A] stand-in and must be labelled.
7. **`drive_get(IF_SD, 0, 1)` index semantics** in QEMU 10.0.0 (`-drive if=sd,index=1`).
8. **`AVF_INFO` content** the app checks, if anything, before `DCIM` is listed.
9. **README size statement** for `vmlinux.bin` (7,008,256 B listed vs 6,610,952 B measured with the
   same hash). Report to the README owner; not edited here.

## 8. Exact commands (read-only)

```sh
fdtdump artifacts/a6700-boot/cxd90057.dtb | grep -n "emmc0\|mmc"
grep -a -b -o "emmc[0-9a-z_-]*\|mmc[0-9a-z_-]*" artifacts/a6700-boot/vmlinux.bin
grep -h "GIC-0 \(210\|212\|214\|220\) " artifacts/a6700-boot/analysis/*/cmd_INT*.txt | sort | uniq -c
grep -h "UDTR_MEDIA" artifacts/a6700-boot/analysis/*/uart0.log artifacts/a6700-boot/run-*/uart0.log | sort | uniq -c
shasum -a 256 artifacts/a6700-boot/vmlinux.bin artifacts/a6700-boot/cxd90057.dtb \
  emulators/qemu-a6700/hw/arm/sony-a6700.c artifacts/a6700-boot/analysis/removable_sd_static_check.py
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/removable_sd_static_check.py
```

The MOVK and literal scans of `emmc.ko` and `mmc_drv.ko` were run with a small read-only
AArch64 decoder kept outside the repository (session scratch, not committed). They are
reproducible from the description in 2.4 and are not required for the static check.

Result of the static check at the time of writing: `RESULT PASS` (udif 5 records, DT 1 node,
machine wiring 2 items), with the CID item reported as `OPEN` (not counted).
