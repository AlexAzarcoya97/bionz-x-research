# E0867: `libmpr.so` 5th-Body (`ZV-E10` 2.03) M2D/Gate-6 Parity and `ILCE-6400` `mp4libIf.cpp` `tkhd` Writer Caller Chain

**Date:** 2026-12-07
**Area:** `libmpr` (`U-13`, `U-14`)
**Inputs / Receipts:**
- `ZV-E10` 2.03 `libmpr.so` (`artifacts/tests/qemu-cp12/payload/extract/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`, `13,021,036` B, SHA-256 `e68436d1c7b5387c96cec4c126e482f52a4da8626b211dc4e9317a988a89674a`)
- `ILCE-6400` 2.00 `libmpr.so` (`40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`)
- Receipt: `artifacts/tests/tier1-libmpr-e0867/receipt.json`

---

## 1. 5th-Body `ZV-E10` 2.03 M2D & `EncOpen` Gates 1–6 (`U-14`)

Capstone Thumb-2 disassembly of `ZV-E10` 2.03 `libmpr.so` establishes full structural parity with `ILCE-6400` 2.00 (`E0848`), `ILCE-7M3` 4.04 (`E0848`), `DSC-ZV1` 2.01 (`E0848`/`E0855`), and `ILCE-7C` 2.03 (`E0865`):
- **`MprLibCore::GetPictureSize` (`0x008a4678`):** Identical 15-entry `tbb` table (`0..0x0e`: `1280×720`, `1440×1080`, `1920×1080`, `3840×2160`, `720×480`, `720×576`, `640×480`, `800×480`, `640×360`, `480×270`, `7680×4320`).
- **`MprLibCore::EncOpen` (`0x008a4930`):** Enforces Gates 1–6 in sequence: Gate 1 `GetPictureSize` (`0x008a4678`), Gate 2 `[r5, #4] == 0x200` and `[r5, #0xc] == 2`, Gate 3 `0x008a4380`, Gate 4 `0x008a43d8`, Gate 5 `0x008a4364`, and Gate 6 `0x008a3f6c`.
- **Gate 6 (`0x008a3f6c`):** Identical 20-case bitmask switch over `r0` (`0x6`, `0x8`, `0x10`, `0x20`, `0x40`, `0x80`, `0x100`, `0x200`, `0x400`, `0x800`, `0x1000`, `0x2000`, `0x4000`, `0x8000`, `0x10000`, `0x20000`, `0x40000`, `0x80000`, `0x100000`, `0x200000`).
- **`mxfIfo_CommonSequence::CnvRecQualityMBtoMPR` (`0x008dfb70`):** Identical 12-entry `tbb` mapping (`0x38, 0x36, 0x34, 0xc2, 0xc3, 0xbd, 0xbe, 0xc5`) plus `(8,8)->0xc4`, `(0xe/0xf, 4/7)->0x33/0x31`, and `(7,0xf,9,7)->0xc1`.

---

## 2. `ILCE-6400` `mp4libIf.cpp` `tkhd` & `avc1`/`stsd` Caller Chain (`U-13`)

Full Thumb-2 `BL`/`B.W` trace back from the `+0x87072c` `tkhd` writer (`E0865`) in `ILCE-6400` `libmpr.so`:
- **`+0x87072c` (`tkhd` writer):** Stores `r1` -> `[r0, #0x60]` (width) and `r2` -> `[r0, #0x64]` (height), and checks `cmp r3, #5` (`+0x870744`).
- **Sole direct caller `+0x858256`:** Null-checks `r0` (`cbz r0, #0x858264`) and tail-calls `b.w #0x87072c` (`+0x858260`).
- **Upstream caller `+0x851758` (`mp4libIf.cpp:916` / `0x394`):** Sets `movs r3, #5` and calls `bl #0x858256`, passing caller-supplied `(r0=tkhd_obj, r1=width, r2=height)`.
- **Adjacent sibling `+0x85173e` (`mp4libIf.cpp:903` / `0x387`):** Calls `bl #0x8581f0` -> `bl #0x8705d4` (`avc1`/`stsd` sample-entry writer).

---

## 3. Boundaries

- Offline Capstone static analysis of `ZV-E10` 2.03 and `ILCE-6400` 2.00 `libmpr.so`; non-16:9 runtime `tkhd` patching and remaining CXD90045 bodies remain open (`F02`, `F05`).
