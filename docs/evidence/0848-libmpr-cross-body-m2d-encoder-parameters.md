# E0848 - libmpr.so cross-body M2D encoder parameter matrix (ILCE-6400 2.00, ILCE-7M3 4.04, ZV-1 2.01)

2026-12-07. Offline static comparison of `MprLibCore::GetPictureSize`, `mxfIfo_CommonSequence::CnvRecQualityMBtoMPR`, and `MprLibCore::EncOpen` (plus its gate helpers 1-5) across three canonical `libmpr.so` binaries (`ILCE-6400` 2.00, `ILCE-7M3` 4.04, `ZV-1` 2.01). No camera, USB, service mode, or network access.

This record extends the single-body E9570 `M2D` decode to a three-body matrix (`U-14`) and decodes the four previously un-decoded `EncOpen` gate helpers (`Gate 2`..`Gate 5`).

## Inputs

| Body | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `ILCE-6400` 2.00 | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so` | 12,740,352 B | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `ILCE-7M3` 4.04 | `firmware/extracted_a7m3_404/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so` | 12,516,292 B | `16b0260a33748838ba05fdb79e11392e7562052f79ed072123b1bf991bab966d` |
| `ZV-1` 2.01 | `firmware/extracted_zv1/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so` | 13,016,964 B | `9560859c777b2e238e3b86c5d84e5edb2be8c3e17222e84a9d5a7a90e2ec4be9` |

Note: `firmware/extracted_FirmwareData_ILCE6400V200/.../lib/libmpr.so` has identical SHA-256 `40a86215...` to `extracted_a6400`. Receipt: `artifacts/tests/libmpr-cross-body-m2d-2026-12-07/receipt.json`.

## Method

Dynamic symbols were resolved via `pyelftools` `.dynsym` (`_ZN10MprLibCore14GetPictureSizeEN3MPR11VResolutionEPtS2_`, `_ZN21mxfIfo_CommonSequence20CnvRecQualityMBtoMPRE...`, `_ZN10MprLibCore7EncOpenEPN5MprIf12EncOpenParamE`) and disassembled in Thumb mode using Capstone 5.0.7 (`skipdata=True`). Each `tbb` table, branch target, immediate store, and `EncOpen` `bl` gate sequence was extracted directly from the binary.

## Results

### 1. `MprLibCore::GetPictureSize` across bodies

- **`ILCE-6400` 2.00 (`0x87F6AC`)** and **`ILCE-7M3` 4.04 (`0x85D798`)** are identical in table bounds (`0..12`, 13 entries; `> 12` errors) and dimensions:
  - `0: 1280x720`, `1: 1440x1080`, `2: 1920x1080`, `3: 3840x2160`, `4: error`, `5: 720x480`, `6: 720x576`, `7: 640x480`, `8: 800x480`, `9: 640x360`, `10: error`, `11: error`, `12: 480x270`.
- **`ZV-1` 2.01 (`0x8A36D8`)** extends the bound to `0..14` (`cmp r0, #0xE`, 15 entries):
  - Entries `0..12` match `ILCE-6400` and `ILCE-7M3` identically.
  - Entry `13`: error (no store, returns `0`).
  - Entry `14`: **`7680x4320`** (`0x1E00 x 0x10E0`, 8K) at `0x8A375C`, returns `1`.

### 2. `mxfIfo_CommonSequence::CnvRecQualityMBtoMPR` across bodies

- **`ILCE-6400` 2.00 (`0x8B7B38`)** and **`ZV-1` 2.01 (`0x8DC964`)** share the 6-argument mangled signature (`...MBP_SCCLIPFORMAT_t15MBP_SCBITRATE_t17MBP_SCFRAMERATE_t17MBP_SCIMAGESIZE_tPbPN8PubCodec14PictureQualityE`), 12-mode `tbb` (`1..12`: `0x36, 0x38, no-store, 0x34, no-store, no-store, 0xC2, 0xC3, 0xBD, 0xBE, 0xC5, 0xC5`), and all four override constants (`0xC4`, `0x33`, `0x31`, `0xC1`).
- **`ILCE-7M3` 4.04 (`0x897994`)** differs in three ways:
  1. 5-argument mangled signature without `MBP_SCFRAMERATE_t` (`_ZN21mxfIfo_CommonSequence20CnvRecQualityMBtoMPRE18MBP_SCCLIPFORMAT_t15MBP_SCBITRATE_t17MBP_SCIMAGESIZE_tPbPN8PubCodec14PictureQualityE`).
  2. 11-mode `tbb` (`cmp r2, #0xA`, modes `1..11` only: `0x36, 0x38, no-store, 0x34, no-store, no-store, 0xC2, 0xC3, 0xBD, 0xBE, 0xC5`; mode 12 is out of range).
  3. Only three override paths (`0xC4`, `0x33`, `0x31`); the fourth `(r4==7, source==0xF, mode==9, framerate==7) -> 0xC1` override is absent.

### 3. `MprLibCore::EncOpen` 6-gate chain and decoded Gate 2..5 contracts

All three bodies call six gates in identical order and return `0` on pass or `5` on any failure:

| Body | `EncOpen` | Gate 1 (`GetPictureSize`) | Gate 2 (`[+0x14]`) | Gate 3 (`[+0x1C]`) | Gate 4 (`[+0x18]`) | Gate 5 (`[+0x04]`) | Gate 6 (instance) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ILCE-6400` 2.00 | `0x87FAB0` | `0x87F6AC` | `0x87F5F4` | `0x87F64C` | `0x87F5D8` | `0x87F474` | `0x35F450` |
| `ILCE-7M3` 4.04 | `0x85DB9C` | `0x85D798` | `0x85D6E0` | `0x85D738` | `0x85D6C4` | `0x85D574` | `0x35EA08` |
| `ZV-1` 2.01 | `0x8A3990` | `0x8A36D8` | `0x8A33E0` | `0x8A3438` | `0x8A33C4` | `0x8A2FCC` | `0x376614` |

Decoded helpers across all three bodies:
- **Gate 2** (`[param+0x14] -> u8`): `tbb` over `0..3` maps `{0: 0, 1: 1, 2: 3, 3: 2}` and returns `1`; `> 3` logs, stores `0`, and returns `0` (identical across all 3 bodies).
- **Gate 3** (`[param+0x1C] -> u8`): `tbb` over `0..14` maps `{0: 0x02, 1: 0x01, 2: 0x00, 3: 0x03, 4: 0x04, 5: 0x05, 6: 0x06, 7: 0x07, 8: 0x08, 9: 0x20, 10: 0x33, 11: 0x32, 12: 0x31, 13: 0x30, 14: 0x34}`, `> 14` stores `0xFF`, always returns `1` (identical across all 3 bodies).
- **Gate 4** (`[param+0x18] -> u8`): maps `0 -> 2`, `1 -> 3`, else `0`, always returns `1` (identical across all 3 bodies).
- **Gate 5** (`[param+0x04] -> (&a, &b)`): validates discrete `u32` selector values against an inline switch tree, storing `(a, b)` and returning `1`, or logging, storing `(0, 0)`, and returning `0`:
  - `ILCE-6400` 2.00 and `ZV-1` 2.01 accept **21** values: `{0x6, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000}`.
  - `ILCE-7M3` 4.04 accepts **20** values (`{0x6..0x200000}`), omitting `0x400000`.

## Assumptions, Limits, and Next Boundary

- Static disassembly only; no runtime `EncOpen` replay was executed on `ILCE-7M3` 4.04 or `ZV-1` 2.01.
- Gate 6 (`0x35F450` / `0x35EA08` / `0x376614`) and downstream codec bitrate/VBV parameter propagation are not decoded here (`F05`).
- Other CXD90045 bodies not extracted under `firmware/` (`ILCE-7C`, `ZV-E10`, `ILCE-6100`) are outside this 3-body sample.

## Files

- `artifacts/tests/libmpr-cross-body-m2d-2026-12-07/receipt.json`
- `docs/map/sources/libmpr.toml` (`E0848`, `MPR24`, `MPR25`, `F05`)
- `docs/libmpr-map/shards/M2D_mprlib_encoder_params.json`
- `docs/map/coverage.toml` (`U-14`: `untouched` -> `partial`)
