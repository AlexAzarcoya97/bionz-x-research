# E0796 — ILCE-7M3 4.04 live view in QEMU `sony-a7m3`: the shooting-screen kernel fault is a write-only RCRAW/IDT register read back as 0; with opt-in `idt-reg-readback` the YUV layer (VPH channel 51) scans out the synthetic bars source

Date: 2026-11-29. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Follows
[E0795](0795-ilce-7m3-live-view-prerequisites-dfe-lp-idt-thermistor.md).

Labels: [C] confirmed by a run receipt, disassembly or test, [I] inference, [A] assumption.

## 0. Short answer

[C] Every E0795 boot with the F01 option set (run38, run39, run41, run44 and three repeats
run45–run47) takes a kernel-mode fault in the av-cam task `liro-kliro_80` when the shooting
screen opens: `Unhandled fault: page domain fault (0x01b) at 0x000000b0`, PC `0x637C6B6E`.
The NULL base comes from the RCRAW/IDT register `0xF30317C4`. av-cam writes a buffer address
there and later reads it back, but the model's `0xF3030000` page rule (taken from an ILCE-6400
boot in which this word is never read) answers 0.

[C] With a new opt-in contract `idt-reg-readback=on` (`IDT_REG_READBACK=1`), words of that
page which the guest wrote read back their last value. The fault is gone, and the firmware
programs VPH channel 51 with two DMM frame buffers. The stock shooting screen then shows the
`liveview-source=bars` chart under the full OSD in 4/4 boots (run48–run51). Before the fix this
happened in 0 of 7 boots (run41, run44–run47 and the two earlier F01 runs).

The per-frame `AllocNew: ERR_DMM_RET_CODE!: -1, 0xe0b00` / `Can't get sds face mem` /
`FATAL! ImageParam_Sync.cpp:203` loop and the `VD_Post wait timeout` counter of E0795 do not
appear in any boot with the fix [C]. They appear only after the fault, in 3 of its 5 runs, so
they are read as its consequence [I]. The assumed DFE DRAM id of E0795 (`dfe-dram-mr8`) is not
needed: run51 runs without it, logs `CS0/1 combination not found`, and still shows the same
picture [C].

The picture is a synthetic chart injected into the front-end models, as on the ILCE-6400 in
E0591. It qualifies the application's live-view path (frame buffers, channel 51 scan-out, OSD
composition), not the image sensor.

## 1. Inputs and tools

| input | SHA-256 |
| --- | --- |
| `av-cam.bin` (4.04, from `artifacts/qemu-a7m3-4.04/data-e0791/`) | `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7` |
| `kmod/dmm.ko` (4.04, `0700_part_image/dev/nflasha15`) | `f0df6a0e335e8a1bf71c01b9a7d1caeefdb8c7353f96ec8c699a0b3c8d6e1ae6` |
| `setting/DmmConfig.bin` (4.04, `0800_appli`) | `3de50aead57d7ceb4d39e0ba75073d0c8c316707d65cbeb42c46faa326685262` |
| `qemu-system-arm` with this change (QEMU 11.1.3 + overlay) | `877295eebdd0e595e2a4492289474cf58bd6b442e1995b3af12fb55dcbd2f2b7` |

Boot inputs, sub-micro frames (`86ced27a…`) and `idt_cam.bin` are the E0795 set. The base and the
F01 options are the E0795 §4 list. Each run then plays the scripted first-boot wizard (E0794), and
`pmemsave` saves `LOGB` (PA `0x03085000`, `0x478000`) right after the wizard and again 45–240 s
later. Proprietary inputs, receipts and screenshots stay outside Git.

## 2. Repeats of the E0795 configuration (run45–run47)

Counts of LOGB lines (LOGB is a ring, so the counts are a lower bound), kernel log and VPH log:

| run | options beyond base + F01 + `IMAGER_THERMISTOR=1 DFE_DDR_LP=1 IDT_CAM` | ERR_DMM 0xe0b00 | FATAL ImageParam_Sync / VD_Post | fault at `0x637C6B6E` | ch51 programmed |
| --- | --- | --- | --- | --- | --- |
| run41 (E0795) | — | 0 | 0 / 0 | yes | no |
| run44 (E0795) | `DFE_DRAM_MR8=0x1F` | 43 | 43 / 42 | yes | no |
| run45 | `DFE_DRAM_MR8=0x1F` | 0 | 0 / 0 | yes | no |
| run46 | `DFE_DRAM_MR8=0x1F` | 42 | 93 / 93 | yes | no |
| run47 | `DFE_DRAM_MR8=0x1F` | 0 | 92 / 92 | yes | no |

[C] The DMM loop is not stable (2 of 4 identical runs); the fault is (5 of 5, also in run38 and
run39). It comes at guest 202–207 s, right after the scripted wizard dismisses its last notice
(about 358 s host time), that is, when the shooting screen opens. In each of these runs the
kernel console output ends with that fault's backtrace.

## 3. The fault

```text
Unhandled fault: page domain fault (0x01b) at 0x000000b0
Internal error: : 1b [#1] PREEMPT SMP
PC is at 0x637c6b6e   LR is at 0xf   psr: 00000033 (SVC, Thumb)
r0 : 000000b8  r3 : 0000002c  r4 : 00000000  r5 : 00000000  fp : 0000001e
Process liro-kliro_80 (pid: 247)
```

[C] Static chain in the 4.04 av-cam (Thumb):

- `0x637C6D60` calls `0x637C6B00` once per `0xE04`-byte record when `0x63B3EB14` returns 1.
- `0x637C6B00`: `0x63B3EB44(&tmp)` loads `tmp = *(u32 *)0xF30317C4` (literal at `0x63B3EB5C`,
  load at `0x63B3EB4E`). Then `r5 = 0x63C0CDDC(tmp, 0x10, 3)`, which tail-calls `0x635E3C34`,
  an indirect call through the liro service table (`+0x14` → `+0x304`), converting the
  address. With `tmp = 0` the result is 0. The copy loop at `0x637C6B6E` then reads
  `[r5 + idx*4 − 8]`, which is address `0xB0` in the receipt.
- The ILCE-6400 rule table of the `0xF3030000` page (`cxd90045_f303_rules`, L0105) lists `+0x17C4`
  as "write-only 0x16796000 at 0x63788006 …, no read", so its read reply is 0.
- [C] With the option, HMP `xp /8wx 0xF30317C0` on the shooting screen (run51) reads
  `0xfe413e80 0x16796000 0x016000f0 0 0 0x1679af28 0x1679aed8 0x645d9778`. The ILCE-7M3
  firmware writes the same `0x16796000` to `+0x17C4` that the ILCE-6400 does.
- Other av-cam literals in the same `+0x17B0..+0x17FC` block (`0x63B4xxxx`–`0x63B5xxxx`, the
  IDT/RCRAW driver) show more readers, so a per-offset fix would be incomplete. The contract
  below applies to the whole page.

## 4. The contract: `idt-reg-readback` (opt-in)

`sony_a6400.c`: the shared rule-table window (`Cxd90045F292`) gains an optional per-word
"written" flag. Only the `0xF3030000` page allocates it, and only when
`idt-reg-readback=on`. With the flag:

- a word ruled `ZERO` that the guest wrote reads back its stored value;
- words never written still read 0;
- `RF` and `CONST` rules are unchanged;
- the default (option off) is byte-for-byte the previous behaviour.

`run.sh`: `IDT_REG_READBACK=1` → `idt-reg-readback=on`.

[A] The page behaves as a read/write register file. This is an assumption about the hardware,
supported only by the firmware reading back what it wrote; no camera reading is involved.

## 5. Runs with the contract

| run | options | fault | ERR_DMM / FATAL / VD_Post | ch51 | shooting-screen capture |
| --- | --- | --- | --- | --- | --- |
| run48 | base + F01 + E0795 set + `DFE_DRAM_MR8=0x1F` + `IDT_REG_READBACK=1` (+ guest console reads of `/proc/udm/dmm_*`) | none | 0 / 0 / 0 | yes | bars + full OSD |
| run49 | same, no console reads | none | 0 / 0 / 0 | yes | bars + full OSD |
| run50 | same | none | 0 / 0 / 0 | yes | bars + full OSD; 45 s later `NO CARD`, a SteadyShot `8 mm` warning and a `30"` shutter |
| run51 | same **without** `DFE_DRAM_MR8` | none | 0 / 0 / 0 (`CS0/1 combination not found` 1) | yes | bars + full OSD (same file size as run49/run50) |

[C] VPH log, the same in all four runs:
`[VPH] ch51 base=0x14fbc000 lb=0x400 skip=0x80 lines=570 en144=0x1000233`, then
`base=0x14e90000`, then `0x14fbc000` again (double buffering).

[C] Guest `/proc/udm/dmm_extents` in run48 (console read at 490 s host time) shows both buffers
as DMM extents of the firmware's own allocation:

- `0038` = `0x14E90000`, `0039` = `0x14FBC000`;
- both are type `0x3A`, `0x12C000` bytes each;
- both sit under root extent `0005` (type `0x4EC`, `0x14000000`, `0x06000000` bytes).

`/proc/udm/dmm_rule` reads `[0000]` (AllocRule 0), and `dmm_powersave` shows the CodecDDR
power-on at guest 263.9 s.

[C] In run48, 4 min after the shooting screen, the screen is black and LOGB logs `OFF_BY_APO1`
and `ActionModelSuspend`. This is the stock auto power-off after inactivity (no key is pressed
after the wizard), not a fault.

## 6. DMM unit 0xE0B00 (for the record)

[C] `AllocNew` (`0x6396AE2C`) prints `ERR_DMM_RET_CODE!: <status>, <arg0>, <arg1>, <arg2>`, so
`0xE0B00` is its first argument, the DMM unit type. The original `dmm.ko` table parsers (the
E0035 slice, `dmm_ext_tbl_Init` and `dmm_unit_tbl_Init`, both returning 0) read the 4.04
`DmmConfig.bin` as 363 extent headers and 588 unit records. Unit `0xE0B00` maps to extent
`0xE4`, a parent whose single leaf `0x246` is 1 MiB, under root `0x5`. This unit is not touched
by the fix and does not fail with it.

## 7. Tests and checks

- `tests/test_qemu_a7m3_liveview_prereqs.py` gains `QemuIdtRegisterReadbackTests` (qtest):
  - with the option, `+0x17C4` written `0x16796000` reads it back, `RF` word `+0x17C0` reads
    back, and never-written `+0x0000` reads 0;
  - without the option, `+0x17C4` reads 0 as before;
  - the `run.sh` mapping check covers `IDT_REG_READBACK`.
- 13/13 tests in the file pass.

## 8. Assumptions and limits

- [A] `idt-reg-readback`: read/write register file on `0xF3030000`. `dfe-ddr-lp`, the 25 °C
  thermistor and the F01 a6400 models as in E0795. `dfe-dram-mr8` is no longer needed for the
  picture.
- The chart is synthetic (`liveview-source=bars`). No ILCE-7M3 sensor or DFE sensor path is
  modelled; the a6400 `DFE_SENSOR` model breaks this body (E0795 run39).
- Run counts are small: 7 boots without the fix, 4 with it. The VPH log prints channel 51 only
  when its programming changes, so per-frame flipping beyond the first three programmings is
  not shown.
- Observer: HMP `xp`/`pmemsave`/`screendump` and guest console reads; no gdbstub,
  single-stepping or TCG plugin in run48–run51. The fault itself was seen in runs with no
  observer other than HMP.
- Not traced: why the ILCE-6400 boot never reads `+0x17C4` while the ILCE-7M3 does, and the
  `VD_Post` / `ImageParam_Sync` code path after the fault.

## 9. Next boundary

The live-view chain from front-end model to the scanned-out YUV layer runs on the stock
shooting screen. Still open for this body:

- the real sensor and DFE input path;
- the DFE DRAM part (C924);
- settings that persist across boots;
- the capture and playback flows that the ILCE-6400 F01 work covers.
