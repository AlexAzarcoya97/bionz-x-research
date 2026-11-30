# E0800 — ILCE-7M3 4.04 power-off in QEMU `sony-a7m3`: CamMain request `0x300E` runs mode-sequencer script `0x60` and parks at step 18 (`WAIT 0x8201`), because module 1 reports `0x011A` instead of `0x0104` until a CaptureManager RAW capture (mode 2) started at power-off completes; in QEMU that capture fails in the sensor readout

Date: 2026-11-29. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Corrects
[E0799](0799-ilce-7m3-avcam-suspend-ter-tsk-stall-and-power-lever-chain.md) section 4 (its
"step `0x60`" reading) and continues its next boundary. Reuses the ILCE-6400 mode-sequencer
layout of [E0544](0544-qemu-a6400-mode-sequencer-waits-at-step-12.md),
[E0549](0549-qemu-a6400-module1-report-comes-from-0x690.md),
[E0550](0550-qemu-a6400-path-selector-already-accepted-0x3003.md) and
[E0557](0557-qemu-a6400-hs-root-order-passes-step-12.md) (map area `qemu.avcam-sequencer`).

Labels: [C] confirmed by a run receipt, disassembly or probe, [I] inference, [A] assumption.
No emulator code changes in this record.

## 0. Short answer

- [C] **E0799's "step `0x60`" is the script number, not a step.** av-cam's `CamMain` request
  path is the ILCE-6400 mode sequencer of E0544/E0550. For request `0x300E` from path 2 the
  path selector selects script `0x60` (42 steps at `0x63E8936C`) and the new path `0x20`. The
  bit-`0x8000` word that E0799 called an "end marker" is a **wait step**: its low 13 bits are a
  module mask.
- [C] **Where `0x300E` stops.** Script `0x60` is parked at **step 18, `WAIT 0x8201`** (modules
  1 and 10). Module 10 reports its target `0x0A92`. **Module 1's target is `0x0104` and it
  reports `0x011A`**, so the wait never passes, the request is never handed to the model task
  and libObj `CameraBackground` never gets its reply.
- [C] **What module 1 waits for.** `VD_Sequence` publishes module 1's report from `0x63935C38`.
  For request `0x0104` that function returns the request only when av-cam's "detect control"
  flag `0x64752F9F` is 0, or when CaptureManager's capturing flag `0x64685BBA` is 0 and
  `0x638E607C(1, 0x11)` is non-zero. Otherwise it keeps the old state.
- [C] **The capture.** After the lever, the module-1 handler `0x63936BF2` (requests `0x0104` and
  `0x0141`, detect-control flag set) starts a **CaptureManager capture in mode 2**
  (`0x638F001C`, which sets `0x64685BBA` = 1). Nothing clears that flag in the run.
- [C] **Why it never ends in QEMU.** The capture logs
  `EC_ASSERT EC_CaptureRaw_DSLRGP.cpp:4666`, `eyePtn:255 is unusable in driveMode:43`,
  `DrvSGC0:Last frame is not started.` and `WaitCallback Timeout Error by waiting flg pattern
  200`, followed by a dump of the sensor readout blocks (SGC, AIF, RC, Mwrap, Img, Lnk, Rcv).
- [I] At power-off, av-cam takes a RAW capture before it moves module 1 to `0x04`; the
  detect-control flag suggests a detection (for example defect) pass, but its purpose is not
  established. In this machine the readout path for drive mode `0x2B` is not modelled, so the
  power-off chain of E0799 cannot reach `backup_suspend`.
  **Refined by [E0801](0801-ilce-7m3-power-off-capture-dfe-path-end-and-submicro-ram-access.md):** the capture waits for DFE path-end factors (`0xFC0A0014`/`0xFC0A002C`); with `still-capture` it finishes, and the chain then stops at the sub-micro's `0x0D20` state.

## 1. Inputs and tools

| input | SHA-256 |
| --- | --- |
| `av-cam.bin` (4.04, ORIL at VA `0x635C6000`) | `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7` |
| `qemu-system-arm` (E0798 change, run72 binary) | `0790a654dc841215b88f7149b4bcaf798e3a32ca709db7f215f971a96a189982` |
| TCG plugin (`emulators/qemu-a6400/tools/tcg_trace.c`, built for 11.1.3) | `722477cd5ccae2ad9b13dc80ce30210dc6ecead912f6e9f5d9d8005cc09626ed` |

- **Boot options, snapshot and lever:** as in E0799. Every run resumes a copy of the run73
  shooting-screen snapshot (`HDMI_LWAITSTAT=1`, `EXTRA=no_console_suspend`); the lever is HMP
  `sendkey power 150` 20 s after `loadvm`.
- **Dumps:** E0799's run74 (declared warm, no lever) and run78 (`pmemsave` 80 s after the
  lever). Neither used the plugin or a gdbstub.
- **Probes:** the plugin's passive `probe=` with `max_events` raised (the default cap is 10,000
  events; E0799's runs used the default).
- **Disassembly:** `tools.research.bl_disasm` (capstone) at base `0x635C6000`; PC-relative
  literals resolved with the Thumb `add rd, pc` rule of E0544.
- Receipts and dumps stay outside Git.

## 2. The mode sequencer in the 4.04 image (static and dumps) [C]

### 2.1 Path selector

- Request table at `0x6473E0C0`: 16-byte records `{current path, request, function, next}`
  (E0550). The selector object at `0x64339E3C` holds `{table 0x6473E0C0, count 0x181, array,
  applied flag, next request}`; the selected path is the word at `0x64339E28`.
- Of its `0x181` records, 16 carry request `0x300E`. The one for path 2 is record 51 (`0x6473E3F0`):
  `{2, 0x300E, 0x63BEB955, 0x300E}`.
- Selector arrays (halfword 0 is the index):

| array | halfwords | selected |
| --- | --- | --- |
| `0x63E8BD1E` (run74, request `0x3003`) | `0001 0002 0002 …` | path 2 |
| `0x63E8B8CC` (run78, request `0x300E`) | `0002 0060 0020 …` | path `0x20`; halfword 1 is script `0x60` |

- Script records `{id, step table, step count, …}`: `{0x60, 0x63E8936C, 0x2A, …}` at
  `0x6473CC44` and `0x6473CC74`; `{2, 0x63E8A5BC, 0x2B, …}` at six places from `0x6473B1A4`.

### 2.2 Sequencer object `0x64339E58`

Same layout as the ILCE-6400 object `0x64330600` (E0544): `+0x08` active, `+0x0C` step table,
`+0x10` step count, `+0x14` index, `+0x18` targets of modules 1–13, `+0x32` reports of modules
1–13 (high byte = module).

| field | run74 | run78 |
| --- | --- | --- |
| request `0x64339E4C` | `0x3003` | `0x300E` |
| path `0x64339E28` | 2 | `0x20` |
| `0x64339E38` (E0799's "current step") | 2 | `0x60` (the script number) |
| step table / count | `0x63E8A5BC` / 43 | `0x63E8936C` / 42 |
| index | 42 (`0x897F`, all masked modules match) | **18** |

### 2.3 The two scripts

- Script 2 (`0x63E8A5BC`, 43 steps) is the boot script: steps 0–32 equal the ILCE-6400 table
  in E0557, and step 42 is `0x897F` as in E0702.
- Script `0x60` (`0x63E8936C`, 42 steps), the `0x300E` script:

```
 0 011a 021f 0302 0405 0502 0602 0702 0950 0a00 0b10 0c0b 0d00
12 897f 0342 0aa1 8204 0104 0a92 8201 0a93 8200 011a 0a94 8201
24 0a00 8200 0aa8 8200 0104 0a92 8201 0a93 8200 011a 0343 0a94
36 8205 0302 0aa5 8204 0a00 8200
```

- run78 targets: `0104 021f 0342 0405 0502 0602 0702 0000 0950 0a92 0b10 0c0b 0d00`.
- run78 reports: `011a 021f 0342 0405 0502 0602 0702 0000 0950 0a92 0b10 0c0b 0d00`.
- Step 18 is `0x8201`: mask bits 0 and 9, modules 1 and 10. Module 10 matches (`0x0A92`);
  module 1 differs (`0x0104` against `0x011A`).

## 3. Module 1's report (static) [C]

- `VD_Sequence` (`0x6394EFE4`; strings `VD_Seq S`, `VD_Sequence: start delayed …`, `VD_Pre wait
  timeout`) stores the return of `0x63935C38` at `0x640E1A58` (`strh` at `0x6394F194`). The
  run78 dump shows `0x011A` there and in two more copies, `0x640DD338` and `0x640E6178` (run74:
  `0x0102`).
- `0x63935C38` switches on the request halfword (`tbh` at `0x63935F44`, cases
  `0x100`–`0x156`). Its results are the request itself (`0x63936292`), the old state
  (`r4[8] + 0x694`, `0x6393629E`) or fixed codes.
- Request `0x0104` → `0x6393607C`:
  1. `0x63DC6182()` → `0x637BA18C` returns the byte at `0x64752F9F`. **0 → done.** It is 1 in
     run74 and run78. Its setter `0x637BA130` and clearer `0x637BA17C` sit next to the
     `getAdjCmdArg_detectControlSelect` and `…Area Shortage` strings.
  2. `0x638E2680()` returns the byte at `0x64685BBA`. **Non-zero → old state.** It is 0 in
     run74 and **1 in run78**.
  3. Otherwise done only when `0x638E607C(1, 0x11)` is non-zero.
- `0x64685BBA` is CaptureManager's capturing flag:
  - set by `0x638E268C`, called from `0x638EEBF2` (`RawMemMgr Wait ReplaceMem`), `0x638F002A`
    (`CaptureManager_FunctionIF.cpp`) and `0x639118A4` (`RawDevInit WAIT_IMG_PARAM`,
    `Stage_CaptureInit`);
  - cleared by `0x638E26C0`, called from `0x638EE1CE`/`0x638EE214` (`LastDetectionEnd`,
    `SetCapturingLvOff`), `0x638EEA46` (`CheckInternalBBOut`) and `0x638EF2AC`
    (`EndRawSequence`).
- `0x63936BF2` handles requests `0x0104` and `0x0141`. With `0x63DC6182() != 0` and its own
  one-shot byte clear, it picks a capture mode from the shooting state and calls
  `0x638F001C(mode, …)`, which sets `0x64685BBA`, initialises the capture context and stores
  the mode.

## 4. Runs after the lever

| run | probes | result |
| --- | --- | --- |
| run85 | flag setter `0x638E268C` and clearer `0x638E26C0`, its three call sites, `0x6393607C`, detect-control setter `0x637BA130` and clearer `0x637BA17C` (`max_events=60000`) | one capture start: `0x638F001C` called from `0x63936DC0` with mode 2, then the flag set (`0x638F002A`), before the first evaluation of request `0x0104`; `0x6393607C` runs 2,029 times without completing; **no clear**; no detect-control write |
| run86 | av-cam logger `0x6396ABC0` (r0 = format string), flag setter and clearer, `0x638F001C` (`max_events=150000`) | 6,193 events (6,191 logger hits); one capture start (mode 2) and one flag set, no clear; the log sequence is below |

run86 log lines, decoded from the image (counts in the 130 s after the lever):

- Before the capture start (live-view teardown): `P2S Error:Last trans is not end.` (262),
  `P2SWaitTransComp: wai_flag error -50` (131), `[SetZpdPreOutParams]Last frame misfire?`,
  `ZpdPreSGC`/`OfSGC`/`LnkSGC`/`RcvSGC: Last frame is not started.` (127 each).
- At the capture start:
  - `EC_ASSERT EC_CaptureRaw_DSLRGP.cpp:4666` (`0x63B921B6`: `0x63DCC57A(…) != 0` and
    `0x63B64608() == 0`);
  - `Release ofmt0Block Vcount always <= 2`;
  - `eyePtn:255 is unusable in driveMode:43` (`0x637A21A0`; the caller passes eye pattern
    `0xFF`, and the drive-mode entry's `+0xB8` mask does not allow it);
  - `DrvSGC0:Last frame is not started.`;
  - `WaitCallback Timeout Error by waiting flg pattern 200` (`0x63918652`, pattern `0x200`);
  - `-- Res:69 id3 mode43,… --` and a full dump of the readout state (Drv/Rcv/Lnk/Img/Of/Zpd
    counters, SLVS-EC link status, IIF/HEAD/ARC/CAS/DEV SGC, AIF R0–R2/W0–W2, DST and RC
    windows).
- Afterwards only the per-frame `int_BONOBO_*` jitter lines (1,920 each) and a few `P2S Error`
  lines repeat.

## 5. Checks

- The run78 values come from a dump without the plugin or a gdbstub (E9211 observer-free rule).
  run85 and run86 agree with it: the flag is set once after the lever and never cleared.
- The step tables, selector records and switch tables are read from the image, not from RAM.
- The sequencer layout and step encoding are checked against E0544/E0557: same object offsets,
  same boot steps 0–32 and the same final step `0x897F`.
- No emulator code or test changed. `tools.research.knowledge_map check`: OK. Guardrails
  (`tools.research.ci_check --summary`): 6/6.

## 6. Assumptions and limits

- [A] The `hdmi-lwaitstat` assumption of E0798 is still active in every run.
- [I] The purpose of the power-off capture (a detection or defect pass) is inferred from the
  flag's neighbouring strings and the `LastDetectionEnd`/`CheckLastDet` clearers; no string
  names it.
- One run per probe set. The capture start and the readout failure were seen in both runs.
- It is not established whether the eye pattern `0xFF`, the `EC_ASSERT` or a missing readout
  model is the first cause of the `0x200` wait timeout.
- No data from an a7 III body exists for the real power-off sequence.

## 7. Next boundary

Make the power-off capture finish in this machine without fabricated completions:

- who passes eye pattern `0xFF` to `0x637A2144` and what drive mode `0x2B` needs;
- what sets flag pattern `0x200` for `WaitCallback` (`0x63918652`) and what starts `DrvSGC0`;
- compare with the ILCE-6400 still capture in QEMU (E0789, `still-capture=on`), whose a7 III
  use clashes with `fe-dmac-poll`.

When the capture ends (`EndRawSequence` clears `0x64685BBA`), module 1 should report `0x0104`,
script `0x60` should pass step 18, and the chain of E0799 section 7 should continue to
`backup_suspend`.
