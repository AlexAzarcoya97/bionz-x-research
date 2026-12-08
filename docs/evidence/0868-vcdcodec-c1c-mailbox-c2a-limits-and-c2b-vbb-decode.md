# E0868: `vcd_firmware.bin` `C1C` `start-param` (`0x80118c98`), `C2A` Open Gate Bounds, and `C2B` `0xbf0751xx` Exhaustive MMIO Scan

**Date:** 2026-12-07
**Area:** `vcdcodec` (`U-01`, `U-02`, `U-03`)
**Inputs / Receipts:**
- `vcd_firmware.bin` (`firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin`, SHA-256 `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2`)
- Receipt: `artifacts/tests/tier1-vcdcodec-e0868/receipt.json`

---

## 1. `C1C` `start-param` (`0x80118c98`) & Mailbox Entry (`U-01`, `U-02`)

Capstone MIPS32LE disassembly of `0x80118c98` and its three `JAL` callers (`0x8011656c`, `0x80117268`, `0x80117c78`):
- **Pre-validation D-cache invalidation (`0x8011651c..0x80116538`):** Translates the ARM physical `ENC_START` parameter pointer into KSEG0 and executes `cache 0x19, ($a0)` in 64-byte steps across `0x80` (`128`) bytes before calling `jal 0x80118c98`.
- **Exact validated struct layout (`$a3`):**
  - `+0x00` (`u8 < 2` -> err `0x3001`), `+0x01` (`u8 < 2` -> err `0x3002`), `+0x04` (`u32 < 0x1000` even -> err `0x3004`), `+0x08` (`u32 < 0x1000` even when `+0x01 != 0` -> err `0x3005`)
  - `+0x0c` width (`[0x20..0x1000]` even -> err `0x3006`)
  - `+0x10` height (`[0x10..0x1000]` even -> err `0x3007`)
  - `+0x14` stride (`>= 0x40`, `>= align_up(width + x_off, align)` where `align = 64` for `InputFormat == 3`, `32` for `InputFormat < 3`, `2` otherwise, and `% 16 == 0`, else err `0x3008`)
  - `+0x18..+0x1b` (`< 2 / < 8 / < 3 / < 3` -> errs `0x3009..0x300c`)
  - `+0x48` `BasebandConf.InputFormat` (`< 7` -> err `0x301e`)
  - `+0x49` `OutputFormat` (when `mode == 1`, `[3..6]` -> err `0x301f`)

---

## 2. `C2A` Open Gate & `3240×2160` Bounds (`Q-C2A-1`, `Q-C2A-2` -> `DECOMPILED`)

- `1996×1332` (`InputFormat = 3`) and `3840×2160` both pass `[32..4096] × [16..4096]` in `0x80118c98` provided `stride >= 2048` (`1996`) or `>= 3840` (`3840`).
- `3240×2160` (`InputFormat = 3`) requires `stride >= 3264` (`(3240 + 63) & -64`); an unaligned `3240` or `3248` caller stride fails at `0x80118e28` with `0x3008`.
- `6000×4000` exceeds `0x1000` (`4096`) and fails at `0x80118d34` with `0x3006`.

---

## 3. `C2B` Exhaustive `0xbf07xxxx` MMIO Scan & `0x8000e074` (`DECOMPILED`)

- Scanning all `lui reg, 0xbf07` (`0x3c00bf07`) instructions in `vcd_firmware.bin` confirms `0xbf075100`, `0xbf075110`, and `0xbf0751b0` are accessed **exclusively** inside `VBB_RX` (`0x8000e6c0..0x8000e7e0`).
- Disassembly of `dead-bitdepth-helper` (`0x8000e074`) shows `*a1 < 2` and `*a2 < 8` dispatch via the 8-entry jump table at `0x801714d8`.

---

## 4. Boundaries

- Offline MIPS32LE static disassembly of `vcd_firmware.bin` (`18b06ba8...`); runtime MIPS32 execution, 10-bit `InputFormat` feeder (`VCD10`), and slice/MB encode loop (`F04`) remain open.
