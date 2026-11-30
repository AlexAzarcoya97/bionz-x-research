# E0801 — ILCE-7M3 4.04 power-off in QEMU `sony-a7m3`: the CaptureManager capture waits for DFE path-end factors (opt-in `still-capture` beside `fe-dmac-poll`, new `dfe-path-end`), then CamMain waits for the sub-micro's `0x0D20` state, which needs a sub-micro RAM-access read (`0x41`/`0x40` frames, new `submicro-mem`) that still does not complete

Date: 2026-11-30. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Continues the
next boundary of [E0800](0800-ilce-7m3-cammain-0x300e-waits-module1-capturemanager-raw-capture.md)
and refines its last inference. Reuses the a6400 still-capture front-end model of
[E0786](0786-qemu-f01-packaged-fsys-media-flows.md) /
[E0789](0789-qemu-f01-raw-jpeg-capture-and-shutter-determinism.md), the DFE "path end"
contract of the `sony-a6000` machine (`emulators/a6000/qemu-overlay/hw/misc/cxd90014_dfe.c`)
and the sub-micro memory-request contract of the `sony-a6000` and `qemu-a7c` machines
(`sony_a6000.c`, from `docs/reference/RE_REBOOT.md` A.4 of that project, and `sony_a7c.c`).

Labels: [C] confirmed by a run receipt, disassembly or probe, [I] inference, [A] assumption.

## 0. Short answer

- [C] **The capture's real wait.** The power-off CaptureManager capture of E0800 does not stop
  in the sensor readout itself. Its `WaitCallback Timeout … flg pattern 200` is
  `twai_flg(0x16, 0x200, …, 3000 ms)` in `CaptureUtilityCAIF.cpp` (`0x63918608`). Bit `0x200`
  is set by the DFECore "complex callback" registered with `setComplexCallBack(cond 0x12)`
  (`0x637A6594`). That callback runs only when **DfeTop `0xFC0A0014` bit 20 and `0xFC0A002C`
  bit 12** are pending: av-cam reads its 64-bit factor word as `(+0x2C << 32) | +0x14`
  (`0x637A61E0`). The dump after the timeout shows `holdingFact` 0.
- [C] `eyePtn:255 is unusable in driveMode:43` (ZpdPre, `0x637A2144`) and
  `EC_ASSERT EC_CaptureRaw_DSLRGP.cpp:4666` (a NULL pointer, logged once) do not stop it.
- [C] **Option A, no new model:** with the a6400 `still-capture=on` front end (whose
  `fe-img-intc` reads `+0x14`/`+0x2C` as status), allowed next to `fe-dmac-poll=on` by mapping
  `fe-dmac-poll` over DMAC channel 5 only, both power-off captures finish and
  `0x64685BBA` returns to 0. CamMain then moves to script `0x63E89274` and parks at step 29,
  `WAIT 0x9201` (modules 1, 10, 13): **module 13 must report `0x0D20` and stays at `0x0D00`**.
- [C] **Option B, new `dfe-path-end=on`** (with `dfe-sensor=on`): `+0x14`/`+0x2C` read latched
  path-end status, and newly enabled path-end bits latch after 5 ms. Its first version served
  `cond 0x12` and `cond 0x20` in a boot, but the capture then timed out on `WaitCallback
  0x440`, which needs the IDT/RCRAW compressor and the FOPD read that only `still-capture`
  provides. B is a partial contract; A is the working path.
- [C] **Module 13 is the sub-micro's state.** Its controller `0x637719D4` parses the slot-B
  frame (type `0x30`) every frame. For request `0x0D20` it requires bit 6 of byte 1 of slot-B
  TLV `0x03` ("hibernate"; set in the package's own frames, clear in the "powered" frames).
  The existing opt-in `submicro-lens-power` already copies that bit from the CPU's TLV `0x0a`,
  but only with `movie-codec-hle=on`. With it, the condition holds.
- [C] **Then a sub-micro RAM-access read.** The controller sends `{0x20000500, 0x100}` (and
  later `{0x00030100, 0x100}`) to av-cam's RAM-access task (queue `0x2804C1`) and publishes
  `0x0D20` only after both replies. That task reads the micro's memory with **CPU frames
  `0x41`** (address, length ≤ `0x78`) and accepts **`0x40` answer frames**: the contract the
  `sony-a6000` and `qemu-a7c` machines already model. The new opt-in `submicro-mem=on` ports
  it (zero-filled regions, [A]).
- [C] **Limit.** With `submicro-mem`, av-cam's receiver accepts the `0x40` pairs (229 times in
  run109), but it only ever processes the answers to its **second** request pair
  (`0x200005F0`/`0x10`); its chunk counter stays at 2, `RAM_ACC_RECV_DWN_FIN` is never logged
  and no reply reaches the controller. The micro's answer timing for av-cam's back-to-back
  request exchanges is not known, so module 13, `0x300E` and `backup_suspend` stay open.

## 1. Inputs and tools

| input | SHA-256 |
| --- | --- |
| `av-cam.bin` (4.04, ORIL at VA `0x635C6000`) | `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7` |
| TCG plugin (`emulators/qemu-a6400/tools/tcg_trace.c`, built for 11.1.3) | `722477cd5ccae2ad9b13dc80ce30210dc6ecead912f6e9f5d9d8005cc09626ed` |
| `qemu-system-arm`, final tree of this record | `df635ee5fccce9ed241703eedf9f97221f58a410b91798f52db53333fa1fe3ef` |

Binaries used by the runs (each rebuilt from the overlay of the same branch; prefixes):

| runs | binary | change in use |
| --- | --- | --- |
| run87–run90 | `0790a654` | E0798 tree, `DFE_SENSOR=1` |
| run91–run93 | `50c08326` | option A |
| run94–run95 | `5e6fceee` | A + first version of B |
| run96–run103 | `514e7176` | A + final B |
| run104–run106 | `ad92e5c5` | + first `submicro-mem` (answer per transfer) |
| run107–run109 | `fa112589` | + `submicro-mem` with exchange positions (code of this record; the final binary differs only in comments) |

- **Boot options:** E0799's set (`HDMI_LWAITSTAT=1`, `EXTRA=no_console_suspend`, the run51
  options of `wizsave.sh`) plus the options named per run. Each option set gets its own
  shooting-screen snapshot (HMP `savevm` after the scripted wizard): run87 (`DFE_SENSOR=1`),
  run91 (`STILL_CAPTURE=1`), run94 (`DFE_SENSOR=1 DFE_PATH_END=1`), run101
  (`STILL_CAPTURE=1 MOVIE_CODEC_HLE=1`), run104 and run107 (`… SUBMICRO_MEM=1`). Every
  snapshot shows the stock shooting OSD over the `LIVEVIEW_SOURCE=bars` chart.
- **Lever:** HMP `sendkey power 150` 20 s after `loadvm` (E0799).
- **Observation:** passive plugin `probe=`/`deref=`/`vmem=` with `max_events` up to 300,000;
  the av-cam logger is probed at `0x6396ABC0` (format string in `r0`). Dumps are `pmemsave 0
  0x10000000` 120 s after `loadvm` (run93, run95, run102, run105, run108). No gdbstub.
- **Disassembly:** `tools.research.bl_disasm` and capstone at base `0x635C6000`.
- Receipts, dumps and snapshots stay outside Git.

## 2. The capture's wait (run86 baseline, run88–run90) [C]

| | run86 (E0800, no `DFE_SENSOR`) | run88 (`DFE_SENSOR=1`) |
| --- | --- | --- |
| `DrvSGC… Last frame is not started` | 10 | 1 |
| Of/Lnk/Rcv/ZpdPre `SGC: Last frame is not started` | 127 each | 126 each |
| `P2S Error: Last trans is not end` / `wai_flag error` | 266 / 133 | 216 / 117 |
| `EC_ASSERT …:4666`, `eyePtn:255 … driveMode:43`, `WaitCallback … 200` | yes | yes |
| `EndRawSequence` (`0x638EF2AC`) | — | not hit |

- The SGC/P2S messages repeat on every live-view frame before the lever, with and without
  `DFE_SENSOR`; live view works in both, so they are not the capture's stop.
- `WaitCallback` (`0x63918608`, `CaptureUtilityCAIF.cpp`) = `twai_flg(0x16, pattern, …)` with a
  3000 ms default. The capture waits for patterns `0x100` and `0x2` (both arrive) and then
  `0x200` (times out).
- `setComplexCallBack(cond, cb)` (`0x637A6594`, called from `0x637A24B0`): `0x63CE5F22` maps
  cond bits 0..3 to `0x80000`/`0x100000`/`0x1000000`/`0x2000000` and bits 4..7 to
  `0x1000`..`0x8000` of the high word; `0x63CE5FD2` clears those bits (writes `+0x14`/`+0x2C`)
  and ORs them into the enables `+0x18`/`+0x30` (accessors `0x637A60B4`..`0x637A6114`).
  run90: `cond 0x12`, callback `0x63D3B5B5`, which sets flag `0x16` bit `0x200`.
- `camIntHandler0` → `0x637A61E0` builds the pending factor word from `0xFC0A0014` and
  `0xFC0A002C` (`0x63CE5FA8`/`0x63CE5FB8`); `judgeComplexCallBack` (`0x637A6418`) masks it with
  `0x0000F000_03180000`. In run90 it runs 669 times during live view and once after
  `setComplexCallBack`.
- Model state before this record: the `dfe-sensor` model (E0757) reads `+0x14`/`+0x2C` as 0
  (write-1-to-clear words); the a6400 `still-capture` front end (`cxd90045_fe.c`,
  `fe-img-intc`) reads them as status and latches newly enabled bits on a 5 ms timer (HLE). The
  ILCE-6000 3.21 uses the same "path end" words (`cxd90014_dfe.c`: `0xFC0A0014` = status of
  DFE source 9; the read-out callback sets flag 22 = `0x16` bit `0x200`).
- Secondary messages: `eyePtn` is `SetZpdPreOutParams` (`0x637A2144`), reached from
  `VD_Sequence`'s `HS_Drv`; the capture's ZpdPre parameters carry `0xFF` (computed by
  `0x63D4E9EC`), live view carries 0. `EC_ASSERT …:4666` fires because `0x63DCC57A` receives a
  NULL pointer; it sets the one-shot flag `0x6468E6F3` and execution continues.

## 3. Emulator changes (all opt-in, defaults unchanged)

| option (`run.sh`) | machine property | change |
| --- | --- | --- |
| `STILL_CAPTURE=1` + `FE_DMAC_POLL=1` | `still-capture=on` + `fe-dmac-poll=on` | The mutual refusal of E0790 is removed. With the Front-End model present, `fe-dmac-poll` is an alias over DMAC channel 5 only (`0xFC01D060..6F`, priority −300); the Front-End model keeps channels 0..4. |
| `DFE_PATH_END=1` (needs `DFE_SENSOR=1`) | `dfe-path-end=on` | `cxd90045_dfe.c`: separate path-end status words read at `+0x14`/`+0x2C` (write-1-to-clear); newly enabled path-end bits (`+0x18 & 0x03180000`, `+0x30 & 0xF000`) latch after 5 ms and raise DFE VIC channel 23. [A] The hardware sets them at the end of the one-shot read-out; no picture data is produced. vmstate subsection. |
| `SUBMICRO_MEM=1` | `submicro-mem=on` | A CPU frame `0x41` (bytes 1..4 address LE, byte 5 length ≤ `0x78`, bit 7 write, data from 6) is answered with type `0x40` (address echo, length, data) at the same position of the next logical exchange; writes are stored and answered with length 0; slot-B frames are left alone. Regions `0x00010100`/`0x80`, `0x00020280`/`0x180`, `0x20000500`/`0x100`, `0x00030100`/`0x100`, [A] zero-filled as on the `sony-a6000` and `qemu-a7c` machines. vmstate subsection. |

`tests/test_qemu_a7m3_capture_dfe_path_end.py` (9 tests) covers the channel-5 alias next to
the Front-End model, path-end latch/ack and its dependency on `dfe-sensor`, and the
`submicro-mem` request/answer, split 128-byte transfers, write/read-back and the default
behaviour.

## 4. Option A: the capture finishes (run91–run93) [C]

- run91 snapshot (`STILL_CAPTURE=1`): wizard and live view as before.
- run92 (probes): after the lever `cond 0x12` → pattern `0x200` arrives; the capture continues
  with `cond 0x20`, waits `0x18000` and `0x440`, reaches `IM::WriteExifMakerNote`, and a second
  capture (`cond 0x11`) follows. No `WaitCallback` timeout.
- run93 dump: `0x64685BBA` = 0. CamMain: state 6, path `0x20`, request `0x300E`, script
  `0x63E89274` (33 steps) at index 29 = `0x9201`.

```
0 011a 0286 0401 0501 0601 0960 0af1 0b10 0c02 0d00 8202 032a
12 8004 0283 032b 0521 0b00 8016 0110 0201 0301 0522 0701 0b01
24 0c06 885f 0101 0a12 0d20 9201 0108 0a13 8201
```

- Targets/reports differ only for module 13: target `0x0D20`, report `0x0D00`. The rear
  screen is black after the lever (display off).

## 5. Option B (run94–run95) [C]

- run94 snapshot (`DFE_SENSOR=1 DFE_PATH_END=1`): wizard and live view as before.
- run95 (first version, which returned the model's whole `irq_stat0`): the path-end factors of
  `cond 0x12` and `cond 0x20` (`0x00160000/0x1000`, `0x00060000/0x2000`) each arrive once and
  `0x64685BBA` returns to 0, but `WaitCallback 0x440` times out; module 1 stays at `0x011A`
  and CamMain at step 18 of script `0x60`. That version also exposed the model's VD/SyncSeq
  bits (`0x00060002`), which av-cam logged as unclaimed every frame (4,480 times); the final
  version reads only the latched path-end words. The final version is covered by the unit
  tests but was not run through a boot.
- `0x440` = `0x40` (or `0x20`) from `CamCore compDecompStart` (MiniRawAfterCap, registered at
  `0x6390EB2E`; the IDT/RCRAW compressor at `0xF3030000`) + `0x400` from `StartRdraw_Read`
  (`CaptureUtilityIDT.cpp`, registered at `0x6391AE4E`; the FOPD read). The flag-`0x16`
  callbacks are the family `0x63D3B5B4..0x63D3B832` (`set_flg` wrapper `0x635E334C`).

## 6. Module 13 = the sub-micro state (run96–run103) [C]

- Report path: the per-frame collector `0x6395209C..0x63952202` writes `reports[i]` with
  `0x63924C60(i, v)`; index 12 comes from `0x640E42A0` (unless `[sb+0x8E] & 0x1000`). The
  producer `0x6376F7D4` (argument `{0x640E0998, 0x640E42A0}`) writes there, every frame, the
  older slot of a two-slot buffer (GOT `+0x1E78`; helpers `0x63CC819C`/`0x63CC81CC`).
- run98: after the lever `0x63952CC2` writes `0x0D20` to `VD_Sequence+0x16` (`0x640E09AE`, the
  request). run99: the producer's own refresh gate `0x64752A1A` is never written.
- run100: the buffer's other writer is the setter `0x6376F798`, called only by the controller
  `0x637719D4..0x63771EF4` (called from `0x63771F2A`, inside `0x63771F28`, which `0x637731D0`
  calls, and from a veneer at `0x63CC847C`); it runs
  every frame (6,432 times) and always publishes `0x0D00`.
- The controller checks the slot-B frame (`[*]+0x100` type `0x30`, checksum at
  `+0x17E/+0x17F`, errors `0x14F`/`0x150`) and, for request `0x0D20` (`0x63771CF8`), requires
  `[0x641EF36C+0x16]` bit 0 or bit `0x40` of `[[0x641EF248+0xC]+5]`, i.e. byte 1 of the data of
  TLV `0x03` in the slot-B frame at PA `0x034324A4`. Otherwise it republishes the old report.
- `submicro-lens-power` (F01, E0785) mirrors bit 6 of the CPU's TLV `0x0a` (TX `0x31` at PA
  `0x034326C8`) into that byte, but only with `movie-codec-hle=on`.
- run101 snapshot (`STILL_CAPTURE=1 MOVIE_CODEC_HLE=1`): wizard and live view as before.
  run102: the CPU sends TLV `0x0a` = `00 60`; slot B carries TLV `0x03` = `00 40 00 02`; the
  condition holds, module 13 still reports `0x0D00`.
- With the condition true the controller (`0x63771D20..0x63771EF6`): if F1 (`0x6465380A`) = 0,
  logs `0x161`, sends `{0, 0x20000500, 0x100}` to queue `0x2804C1` and sets F1; waits for F2
  (`0x646537C2`); then logs `0x162`, sends `{…, 0x30100, 0x100}` and sets F3
  (`0x64653822`); with F2 and G2 (`0x646537C5`) set it logs `0x166` and publishes the request.
  The reply handler `0x63771824` (logs `0x163`) sets F2/G2 when a reply with code
  `0x20000500`/`0x30100` arrives; a reply of type ≠ 1 sets them as well. run102 dump: F1 = 1,
  F2 = F3 = G2 = 0. run103: the queue task receives the message once (`0x63A8B7A8`), dispatches
  it (`0x63A916F0`) and calls `0x63A91690` once; no reply follows.

## 7. The sub-micro RAM-access read (static, run104–run109) [C]

- `0x63A93184(code, …)` is an event logger with a name table at `0x6472156C` (8 bytes per
  code, sent to log queue `0x8F013A`), not a link command: `0xC0` = `RAM_ACC_PRAM_ERR`,
  `0xC1` = `USER_DATA_SEND_HOST`, `0xC2` = `RAM_ACC_RECV_DWN_FIN`; the table also lists
  `Exec Power Off Req`, `Send CA ReBootMem` and `Recived Reboot Data`.
- `0x63A91690` splits the length into `0xF0`-byte rounds (2 for `0x100`; `0xC0` only when the
  count is 0). `0x63A92698` builds a 256-byte exchange whose two halves are type `0x41`
  (payload from `0x63A91478`, CRCs at `+0x7E` and `+0xFE`).
- The link receive path `0x63A91FB0..` checks the second frame's CRC; two `0x40` halves go to
  `0x63A91724` (unless `0x63A9133C` is non-zero, then `0x12`), `0x20`+`0x60` is the normal
  exchange. `0x63A91724` takes the length from `+5 & 0x7F` (≤ `0x78`) and data from `+6` into
  a `0x200` buffer at `0xF0 × index`, decrements the round counter after both halves, and at 0
  logs `RAM_ACC_RECV_DWN_FIN` and reaches the reply sender `0x63A915E4` through `0x63A9166C`
  (which replies on its second call). A zero first length takes the `RAM_ACC_PRAM_ERR` path.
- Observed request (run102 TX at PA `0x034325C8`): `41 f0 05 00 20 10 …` = address
  `0x200005F0`, length `0x10`, the second round of `0x20000500`/`0x100`; the other half empty.
- run104–run106 (first `submicro-mem`, answer at the same position of the next transfer): the
  256-byte exchange arrives as two 128-byte transfers, so the answer pairs come back shifted
  by one frame (`[20, 40(0x20000500)]`, then `[40(0x20000578), 40(0x200005F0)]`) and
  `0x63A91724` is never called (run106: 640 request builds, 1,752 receive checks).
- run107–run109 (positions tracked per logical exchange): `0x63A91724` runs 229 times, each
  time with `[40(0x200005F0, 0x10), 40(0, 0)]`, i.e. the answers to the second request pair;
  the request builder runs twice per receive (458). The round counter (`0x6468C5F3`) stays at
  2 and the index (`0x6468C5F5`) at 1; no `RAM_ACC_RECV_DWN_FIN`, no reply sender, no reply to
  the controller, module 13 stays at `0x0D00` (run108 dump), no suspend on the console.

## 8. Repeatability

One run per configuration unless stated; the same patterns repeat on every capture,
exchange and frame inside each run (counts above). run92/run93 and run102/run105/run108
reproduce the CamMain park at step 29 of script `0x63E89274`.

## 9. Assumptions

- [A] Path-end status latching after 5 ms (`dfe-path-end`, and the a6400 Front-End HLE it
  mirrors) stands in for the end of the one-shot read-out; no picture data exists.
- [A] Sub-micro memory regions are zero-filled; their real content is not known and nothing on
  the power-off path is known to check it.
- [A] E0799's declared stimuli (`hdmi-lwaitstat`, the lever) and E0794–E0798's options.

## 10. Failures and next boundary

- [C] B alone cannot finish the capture (`WaitCallback 0x440`); A does.
- [C] `submicro-mem` serves the frame format but not the order av-cam needs: only the second
  request pair is consumed.
- **Next boundary:** the sub-micro's answer timing for av-cam's back-to-back `0x41` request
  exchanges (which exchange carries which `0x40` pair), from the RAM-access task's state
  (`0x63A9133C`, `0x63A91478`, `0x63A9166C`) or a reference trace; then the second read
  (`0x00030100`), module 13 `0x0D20`, the reply to `0x300E`, `im.elf` `inact_all` and
  `backup_suspend`.
