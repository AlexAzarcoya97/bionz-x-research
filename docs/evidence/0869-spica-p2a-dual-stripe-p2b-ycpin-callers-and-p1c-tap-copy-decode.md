# E0869: `SPICA` `P2A` `NR_STL0`/`NR_STL1` `CLAMP` Identification, `P2B` `YC_PIN` Bodies, and `P1C` `0x63d3d5da` Struct Copy

**Date:** 2026-12-07
**Area:** `spica` (`U-04`, `U-05`, `U-06`)
**Inputs / Receipts:**
- `av-cam.bin` (`firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`)
- Receipt: `artifacts/tests/tier1-spica-e0869/receipt.json`

---

## 1. `P2A` Dual-Stripe Split Register Identification (`0x63951538..0x639516dc`)

Disassembling the two Thumb-2 diagnostic routines (`0x63951538..0x639515c4` and `0x63951650..0x639516dc`) and resolving their PC-relative format strings (`0x63f20c38..0x63f20d05`) resolves the `0xf301118c`/`0xf3011198` and `0xf311118c`/`0xf3111198` anchors:
- **`0xf301118c..0xf3011198` (4 words):** `YC: NR_STL0 CLAMP %08x %08x %08x %08x` (left-stripe NR clamp window, not `in_h`/`v_step`).
- **`0xf311118c..0xf3111198` (4 words):** `YC: NR_STL1 CLAMP %08x %08x %08x %08x` (right-stripe NR clamp window).
- Accompanying stripe offsets dumped in the same routine: `YC: ARC0/1 Offset` (`0xf3000880`/`0xf3100880`), `YC: NR_STL0/1 Offset` (`0xf3014a00..0c`/`0xf3114a00..0c`), and `YC: SIG_STL0/1 Offset` (`0xf3000684`/`0xf3100684`).

---

## 2. `P2B` `YC_PIN` Function Bodies (`U-04` — `3/3` `DECOMPILED`)

Capstone Thumb-2 disassembly of all three `P2B` anchors:
- **`0x6369ffcc` (`yc-pin`):** Diagnostic/wait logger emitting 6 fields (`0x419..0x41e`) from `[r4+4]` and `[r5+0..0x24]` via `0x63d5ad58` (`STATE_YC_PIN_WAITING` at `0x63eb9557`).
- **`0x636a9900` (`yc-pin.api-wrapper`, `ApiYcPinNoBase.cpp`):** Initializes a `0x54`-byte context (`0x636c8fec`), zeroes a `0x44`-byte reply (`0x63ab877c`), sends request `r1` via `0x63c71c9e`, checks `[sp+0x10] == 1` (`0x636a995a`), and commits via `0x636c9234`.
- **`0x6371483c` (`yc-pin.vdf-update`, `VphUpdateYuvCall`):** Calls `vph_update_yuv_prm_gen` (`0x63714040`), validates via `0x63713aa8` + `[r3, #0x118]` (`sl <= 8`), and dispatches `0x63709498`, `0x63c9de82`, `[r6]+0/+4/+8`, and `[r4]+0x4cc/+0x43c`.

---

## 3. `P1C` `0x63d3d5da` Tap-Descriptor Copy (`U-05`)

Disassembling `0x63d3d2c2..0x63d3d63c` proves `0x63d3d5da` (`ldm r3, {r0..r3}; stm.w r6, {r0..r3}`) is part of a field-by-field struct copy (`+0x560..+0x6b0+`) from `r5 = 0x64351898` (`0x64351e44 = r5 + 0x5ac`) into `[r4+0x5ac]`.

---

## 4. Boundaries

- Offline ARM/Thumb static disassembly of `av-cam.bin` (`90d515cf...`); `0xF3011204..10` Open Gate mode-word arithmetic, downstream `[r4+0x5ac]` consumer (`F01`), and `ENC_WAIT_ENCODE` release (`F03`) remain open.
