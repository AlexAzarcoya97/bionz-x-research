# E0859 — `ILCE-7M3` FW 4.04 `av-cam.bin` Shard `S1C` (DMM/DMA) and `S2A` (Mode Sequencer) Static Decode

- **Date:** 2026-12-07
- **Scope:** 100 % offline static Capstone Thumb-2/ARM disassembly audit on canonical `ILCE-7M3` 4.04 `av-cam.bin`. No camera, USB, `/dev/mem`, or runtime execution was performed.
- **Receipt:** `artifacts/tests/avcam-a7m3-s1c-s2a-2026-12-07/receipt.json`

## 1. Inputs and Tools

| Item | Identity |
| --- | --- |
| Target image | `firmware/extracted_a7m3_404/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` |
| SHA-256 | `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7` |
| ORIL base | `0x635c6000`, 57,567 candidate functions, 322 commands (`0x1173ca0`), 759 tags, 177 MMIO pages |
| Tools | `tools.research.avcam_indexer`, `tools.research.avcam_dashboard`, Capstone Thumb-2 disassembler |

## 2. Shard `S1C` (`1C` DMM memory map, cache & DMA coherency)

- **Functions (8 total):**
  - `0x63a3818a` (`238 B`, 109 insns) was already `SPEC_READY` in `docs/avcam-map-a7m3/leaf-dag-functions-1.jsonl`.
  - **6 functions promoted `LOCATED -> DECOMPILED`:**
    - `0x635e2c28` (139 body insns to `0x635e2d90 b.w #0x635e2b88`): configures work-DMA (`0xf0102008..0xf01021d0`), fill engine (`0xf30a1200..0xf30a12c4`), and `0xf3400060..0xf3400264`; calls `0x635e2b20`, `0x635e2b88`, `0x635e2f14`, `0x63c0cdb0`, `0x63c0cddc`.
    - `0x63a82f3c` (38 body insns to `0x63a82fa2 pop {pc}`): channel-6 work-DMA submit wrapper (`0x63d7fe4a`, `0x63c0cddc`, `0x63a83c78`) that packs a 12-byte stack descriptor (`[sp+4..+0xc]`) and sets bit 18 (`0x40000`) in `0xf01021d0`.
    - `0x63a83030` (51 body insns to `0x63a830ae pop {r4, r5, r6, r7, pc}`): references `0xf0102100`; calls `0x63a82fb0`, `0x63a83f54`.
    - `0x63a830c4` (75 body insns to `0x63a83194 pop {r4, r5, r6, r7, pc}`): references `0xf0102100`; calls `0x63a82fb0`, `0x63a83c78`.
    - `0x63a831a4` (66 body insns to `0x63a83258 pop.w {r2..r8, pc}`): accesses `0xf0102004..0xf010210c` and `0xf0103004..0xf0103010`; calls `0x63a82fb0`, `0x63a83ae4`.
    - `0x63a83284` (25 body insns to `0x63a832be pop {r4, r5, r6, pc}`): accesses `0xf010210c`; calls `0x63a82fb0`, `0x63a83aa8`.
  - **1 candidate kept `UNMAPPED`:** `0x63853244` is a Phase-0 false-positive prologue (`0x00e2b590` inside the inline literal pool following `0x63853230 b #0x638532a0`).
- **Tags (3 total, all promoted `UNMAPPED -> DECOMPILED` via PIC `ldr + add pc` verification):**
  - `MemAreaMSDebug_MiniRAW` (`0x63f17429`): `0x6391a21a ldr r0, [pc, #0x24]` (pool `0x6391a240`) + `0x6391a222 add r0, pc` inside `0x6391a1a8`.
  - `MemAreaMSDebug_RAW` (`0x63f172fb`, `0x63f17358`): `0x63919e3c`/`0x63919e42` (pool `0x63919f40`) and `0x63919ec0`/`0x63919ec6` (pool `0x63919f44`) inside `0x63919cc8`.
  - `MemAreaMSDebug_YC` (`0x63f173c1`): `0x63919fa4`/`0x63919faa` (pool `0x63919fd0`) inside `0x63919f48`.

## 3. Shard `S2A` (`2A` Mode sequencer, camera state machine & diagnostics)

- **Functions (27 total):**
  - `0x63be683c` and `0x63be9304` were already `DECOMPILED` in `docs/avcam-map-a7m3/replayed-functions.jsonl`.
  - **25 functions promoted (`1 UNMAPPED + 24 LOCATED -> DECOMPILED`):**
    - 22 `[STATECACHE]` cluster functions (`0x6369dc5c..0x636a151c`, 45..692 body insns each, all ending cleanly in `pop {..., pc}` or `b.w` tail-calls).
    - `0x637a333a` (`Release`, 13 body insns to `0x637a335a pop {r4, pc}`).
    - `0x638f9150` (`seq_brcEncode`, 359 body insns to `0x638f94b0 pop.w {r4..fp, pc}`).
    - `0x638f950c` (`seqSRotateCallBack`, 15 body insns to `0x638f9530 pop {r3, pc}`).
- **Tags (25 total):**
  - 14 tags were already `DECOMPILED`.
  - **5 tags promoted `UNMAPPED -> DECOMPILED` via PIC `ldr + add pc` verification:**
    - `RESTART` (`0x63f5adfe`): `0x639fdc78`/`0x639fdc7a` (pool `0x639fdc88`) inside `0x639fd180`.
    - `rev_af_mode` (`0x63f8eded`): `0x63be6f52`/`0x63be6f56` (pool `0x63be6f74`) inside `0x63be6f0c`.
    - `seqClippingDecCallback` (`0x63f122a1`): `0x638f9588`/`0x638f958a` (pool `0x638f959c`) inside `0x638f956e`.
    - `seqStitchCallBack` (`0x63f12280`): `0x638f9558`/`0x638f955a` (pool `0x638f9568`) inside `0x638f953c`.
    - `seq_panoramaClippingDecode` (`0x63f122c7`): `0x638f9fbc`/`0x638f9fc6` (pool `0x638f9fe4`) inside `0x638f9f4c`.
  - `RecLevel` (`0x63f67fbb`, pointer-table slot `0x6471c878`) remains `LOCATED`; 5 `seq_*` tags (`seq_bigImageClippingDecode`, `seq_bigImageEncode`, `seq_bigImageResizeEncode`, `seq_makePanoramaMakerNoteData`, `seq_panoramaResize`) had 0 direct/PIC code refs in `0x638f8000..0x63900000` and remain `UNMAPPED`.

## 4. Dashboard Verification and Limits

- `python -m tools.research.avcam_dashboard --out docs/avcam-map-a7m3` and `--check` both exited `0` (`322 commands, 759 tags, 177 MMIO pages, 17 ABI items and 57567 functions`).
- `avcam-map-a7m3` maturity:
  - Domain `1C`: `34.38 % -> 58.75 %`
  - Domain `2A`: `30.48 % -> 53.56 %`
  - Overall: `64.40 % -> 64.50 %`
- **Limits:** Static Capstone disassembly only (`DECOMPILED` ceiling); no Unicorn replay or physical camera verification was performed.
