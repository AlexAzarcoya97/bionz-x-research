# E0850 - vcd_firmware.bin VBB width-align callers (0x8000e7f8), VBB_RX (0x8000e6c0), and sa_avce_*_zma.bin cross-body audit

2026-12-07. Offline MIPS32LE disassembly of `vcd_firmware.bin` (`18b06ba8...`) and cross-body SABIN comparison of `sa_avce_*_zma.bin` across `ILCE-6400` 2.00, `ILCE-7M3` 4.04, and `ZV-1` 2.01. No camera, USB, service mode, or network access.

This record tests the `vcdcodec:F03` hypothesis that `VBB width-align` (`0x8000e7f8`) rejects `3240x2160` (`ILCE-6100` `U-02`) on `InputFormat = 3` (64-pixel alignment), decodes `VBB_RX` (`0x8000e6c0`), and audits the three `sa_avce_*_zma.bin` containers (`C2A`).

## Inputs

| Input | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `vcd_firmware.bin` (`ILCE-6400`, `ILCE-7M3`, `ZV-1`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin` | 5,445,340 B | `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2` |
| `sa_avce_performance_plus_zma.bin` | `.../nflasha15_unpacked/sabin/sa_avce_performance_plus_zma.bin` | 228,228 B | `db18de6c170a...` (identical across 3 bodies) |
| `sa_avce_performance_zma.bin` | `.../nflasha15_unpacked/sabin/sa_avce_performance_zma.bin` | 227,332 B | `b67347410e58...` (identical across 3 bodies) |
| `sa_avce_quality_zma.bin` | `.../nflasha15_unpacked/sabin/sa_avce_quality_zma.bin` | 231,044 B | `51181a81f723...` (identical across 3 bodies) |

Receipt: `artifacts/tests/vcdcodec-u02-width-align-2026-12-07/receipt.json`.

## Method

All 32-bit little-endian words in `vcd_firmware.bin` (base `0x80000000`) were scanned for `jal`/`j` and pointer references to `0x8000e7f8` and `0x8000e6c0`, and each site was disassembled with Capstone (`CS_ARCH_MIPS`, `CS_MODE_MIPS32 + CS_MODE_LITTLE_ENDIAN`).

## Results

### 1. `0x8000e7f8` (`width-align`) and all 4 caller sites (`0x8000d9fc`, `0x8000da0c`, `0x8000dd70`, `0x8000dd80`)

- `0x8000e7f8` masks `a0 &= 0xff`, returns `0x20` (32) for `0 <= a0 < 3`, `0x40` (64) for `a0 == 3`, and `2` for `a0 >= 4` (or negative).
- Exactly 4 `jal 0x8000e7f8` call sites exist in the entire 5,445,340 B image (0 `j`, 0 pointer refs), in two functions:
  - **Caller 1 (`0x8000d9fc` / `0x8000da0c`)** reads `lbu a0, 0x14(s1)` (`InputFormat`) and `lhu s0, 0x1c(s1)` (width), then executes `addu s0, s0, v0; negu v0, v0; addiu s0, s0, -1; and s0, s0, v0` — **rounding width UP** to `(width + align - 1) & -align`, clamping `[0x20, 0x2000]` (`[32, 8192]`), and rounding height `0x1e(s1)` up to even (`(h + 1) & -2`).
  - **Caller 2 (`0x8000dd70` / `0x8000dd80`)** performs the identical round-up on `lbu a0, (s1)` and `lhu s0, 8(s1)` (`(width + align - 1) & -align`, clamped `[32, 8192]`, height `(h + 1) & -2`).
- **Impact on `F03` (`ILCE-6100` `3240x2160` abort):** `vcd_firmware.bin` does **not** reject `3240` in `0x8000e7f8` or its callers; instead it rounds `3240` up to `3264` (`(3240 + 63) & -64 = 3264`) for `InputFormat = 3`. Any `3240x2160` failure caused by 64-pixel alignment therefore arises from a caller/encoder stride mismatch against the `3264`-padded VBB frame or downstream in `av-cam.bin`/hardware, not an explicit rejection inside `0x8000e7f8`.

### 2. `VBB_RX` (`0x8000e6c0`) and `sa_avce_*_zma.bin` cross-body parity

- `0x8000e6c0` has 1 caller (`jal 0x8000e6c0` at `0x8000cbe0`). When `[a1] != 6` and `[a1+4] < 2`, it branches on `lbu a3, 0xc(a3)` (`1 -> 0x8000e7bc`, `2 -> 0x8000e7cc`, `3 -> 0x8000e7bc` with `v0=4`), then writes `0xbf075110` (`[a1]`), `0xbf075114` (`(h<<16)|w`), `0xbf075100` (`[a1+4]`), `0xbf075104`, and `0xbf075120`.
- `vcd_firmware.bin` (`18b06ba8...`) and all three `sa_avce_*_zma.bin` SABIN containers (`db18de6c...`, `b6734741...`, `51181a81...`, magic `0x91130aaa`) are byte-for-byte identical across `ILCE-6400` 2.00, `ILCE-7M3` 4.04, and `ZV-1` 2.01.

## Limits and Next Boundary

- Static disassembly only; no `ILCE-6100` `vcd_firmware.bin` image or live hardware run was executed. Confirming whether `3240 -> 3264` VBB padding triggers a downstream stride/encoder abort on `ILCE-6100` remains open (`F03`).

## Files

- `artifacts/tests/vcdcodec-u02-width-align-2026-12-07/receipt.json`
- `docs/map/sources/vcdcodec.toml` (`E0850`, `VCD18`, `VCD19`, `F03`)
- `docs/vcdcodec-map/shards/C2B_vbb_input_format.json` (`width-align`, `VBB_RX` -> `DECOMPILED`)
- `docs/map/coverage.toml` (`U-02`: `untouched` -> `partial`)
