# E0854 - libmpr.so M2B tkhd candidate trace (+0x7F4FF4, +0x82F258, +0x813d9c) and [+0x5c/+0x60/+0x64] store scan

2026-12-07. Offline static disassembly and store/relocation scan of `libmpr.so` (`ILCE-6400` 2.00, `40a86215...`) across `+0x7F4FF4`, `+0x82F258`, all 7 `'tkhd'` (`dhkt`) literal sites, and `0x7F0000..0x840000` (`M2B` / `F02`). No camera, USB, service mode, or network access.

## Inputs

| Input | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `libmpr.so` (`ILCE-6400` 2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so` | 12,740,352 B | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |

Receipt: `artifacts/tests/libmpr-tkhd-writers-2026-12-07/receipt.json`.

## Results

### 1. Full decode of `+0x7F4FF4` and `+0x82F258`

- **`+0x7F4FF4`** is a box parser/dispatcher, not a width/height writer: it validates non-null arguments (`r0..r3`), reads `[r8+0x60]` via `+0x81be74`, compares `[r4+4]` against `[r3+0x18]`, calls `+0x82F258`, branches on the fourcc (`+0x81be50` on `[r8+0x60]` vs `+0x81bee8` on `[r8+0x7c]`), and calls `+0x82f410([r5], [r7+0x14], r4, &out)` (`0x7f508a`) before storing `out` to `[r6]`.
- **`+0x82F258`** is a fourcc classifier (`+0x82f136`, `+0x832434`) that writes `'tkhd'` or `'MTHD'` to `[r4]` (`0x82f290`) and returns `0` or `1`.

### 2. All 7 `'tkhd'` literal sites & `0x7F0000..0x840000` `[+0x5c/+0x60/+0x64]` store scan

- All 7 wire-order `'tkhd'` (`dhkt`) literals in `libmpr.so` are at `0x7f50ac` (`+0x7F4FF4`), `0x813d9c` (`0x813ca0..0x813d82` box allocator/parser calling `0x7ffb64` and `0x812674`), `0x82f2a4` (`+0x82F258`), `0x837304` (`+0x837238` serializer from `E9568`), and `0x862048`/`0x8657b4`/`0x870700` (`+0x86F4D4`/`+0x8705D4` cluster from `E0803`/`E0813`).
- Scanning all instructions in `0x7F0000..0x840000` finds `101` stores to `[reg, #0x5c/#0x60/#0x64]`, of which `45` are non-stack (`!r7`, `!sp`). Inspecting the pairs touching both `+0x5c` and `+0x60` (`0x81e29e`/`0x81e2e0`/`0x81e2ea` linked-list head/tail append; `0x8150da`/`0x8150e8` nibble unpack; `0x82f480`/`0x82f488` zero-init in `0x82f410`) shows **none** writes a `16.16` fixed-point `tkhd` width/height pair.
- Scanning `.rel.dyn` (`R_ARM_RELATIVE`) finds **0** relocated pointers targeting `+0x7F4FF4`, `+0x82F258`, `+0x837238`, `+0x836FA4`, or `+0x7F9580`.

## Limits and Next Boundary

- Static elimination only: `+0x7F4FF4`, `+0x82F258`, and `+0x813d9c` are excluded as `tkhd` width/height writers, leaving dynamic runtime observation (`qemu-a6400` store-watch at clip close, `F02`) as the required next step.

## Files

- `artifacts/tests/libmpr-tkhd-writers-2026-12-07/receipt.json`
- `docs/map/sources/libmpr.toml` (`E0854`, `MPR26`, `F02`)
- `docs/libmpr-map/shards/M2B_xavcs_mp4_muxer.json`
- `docs/map/coverage.toml` (`U-13`)
