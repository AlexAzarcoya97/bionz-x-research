# E0880: SPICA / CCNR / APL / Dual-Stripe / YC_PIN `SPEC_READY` Contract Consolidation (`60.75% -> 97.76%`)

**Date:** 2026-12-07
**Area:** `spica` (`SPC32`+)
**Inputs / Receipts:**
- Consolidated verification receipt: `artifacts/tests/tier1-spica-e0880/receipt.json` (`sha256: 1c0b5af743fa9c529098d27c280d785e9fd4f6dad4c7b01bd1ca13f8227d4134`)
- Target firmware: `av-cam.bin` (`ILCE-6400` 2.00, ORIL base `0x635C6000`, size `16,674,456` B, `sha256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`)
- Upstream machine-readable receipts cross-verified:
  - `artifacts/tests/tier1-spica-e0863/receipt.json` (`2,301` `cxd90045.ccnr` events, `527` `cxd90045.f381` events, IRQ 74/75 ISRs `0x637522d0`/`0x63752344`, `0x64351e44` frame-copy `0x63d3d5da`, `VphUpdateYuvCall` `0x6371483c`)
  - `artifacts/tests/tier1-spica-e0869/receipt.json` (`P2A` `NR_STL0/1 CLAMP` dumps, `P2B` `YC_PIN` callers, `P1C` `0x63d3d2c2`/`0x63d3d5da` struct copy)
  - `artifacts/tests/tier1-spica-e0874/receipt.json` (`P1A`/`P1B`/`P2A`/`P9R` Thumb-2 disassembly & `0xf3011204`/`0xf3111204` zero-literal proof)
- Earlier foundational records: `E0602:sabin`, `E0604`, `E0605`, `E0845`, `E0846`, `E0851`, `E0856`, `E1816`, `E2128`, `E6004`

---

## 1. Consolidated Contract Verification (`62` `DECOMPILED -> SPEC_READY`)

All `62` `DECOMPILED` objects across the six populated SPICA shards were cross-verified against `av-cam.bin` (`capstone 5.0.7` Thumb-2 disassembly, literal/table scans, and BL call-site scans) and prior QEMU/Unicorn receipts (`E0863`, `E0869`, `E0874`, `E2128`, `E6004`), and promoted to `SPEC_READY`:

1. **`P1A_spica_core` (`15` `DECOMPILED -> SPEC_READY`, `16/16` `SPEC_READY`, `100.00%`):**
   - `4` MMIO pages (`0xf3810000`, `0xf3811000`, `0xf3910000`, `0xf3911000`), `9` anchors (`spica.unit0/1.pbl_clkctl`, `sysv_slot`, `monomials.start`, `monomials.end`, `spica.base_table`), and `2` functions (`0x63a1b210` guarded one-time AIF/DMA registration stub -> `0x63a1b284`, `0x63d709c4` Q11 cubic bivariate monomial programmer) alongside `0x63a1b9f4` (already `SPEC_READY` via `SPC01`).
   - Verified `0x63e2374c` 12-byte base table (6 entries pairing `0xf3002000` with `0x80`-spaced channel blocks `0xf3002200..0xf3002480`), `10` distinct `P1A` literal-pool values, `+0x00..+0x27c` control/kick/IRQ/monomial/LUT offsets, and `527` live QEMU `cxd90045.f381` events (`E0863`).

2. **`P1B_ccnr_block` (`26` `DECOMPILED -> SPEC_READY`, `26/26` `SPEC_READY`, `100.00%`):**
   - `6` MMIO pages (`0xf3850000/1000`, `0xf3950000/1000`, `0xf3a50000/1000`), `11` anchors (`ccnr.out_width`, `out_height`, `out_pitch`, `luma_plane`, `sram_in0`, `sram_in1`, `frame0`, `frame1`, `aux`, `apl.subfn_range`, `apl.subfn_block`), and `9` functions (`0x6374f870`, `0x63751296`, `0x6375144a`..`0x6375160a`).
   - Directly verified all `9` CCNR register writer PCs (`0x6374f9cc`, `0x6374f9f4`, `0x6374fa1c`, `0x6375017e`, `0x637501ce`, `0x6375021e`, `0x63750246`, `0x6375035e`, `0x63750576`), all `9` `(id, unit0, unit1)` descriptor table entries (`0x64529ae0`..`0x6452aae4`), `22` `0xf385xxxx` base literals across `0x6374f904..0x63751ff4`, IRQ 74/75 ISRs (`0x637522d0`/`0x63752344`), and `2,301` live QEMU `cxd90045.ccnr` events (`E0863`).

3. **`P1C_open_scope` (`1` `DECOMPILED -> SPEC_READY`, `1/1` `SPEC_READY`, `100.00%`):**
   - `tap.4k.record` (`0x64351e44`): verified producer (`0x639295a0` `stm.w`) and frame-rate struct-copy consumer (`0x63d3d2c2` / `0x63d3d5da` `add.w r3, r5, #0x5a0; adds r3, #0xc; ldm r3, {r0..r3}; stm.w r6, {r0..r3}` with `r5=0x64351898`), backed by `13` live QEMU watchpoint hits (`E0863`).

4. **`P2A_dual_stripe_split` (`9` `DECOMPILED -> SPEC_READY`, `2` kept `LOCATED`, `86.36%`):**
   - `2` MMIO pages (`0xf3011000`, `0xf3111000`), `4` anchors (`stripe.left.in_h`, `stripe.left.v_step`, `stripe.right.in_h`, `stripe.right.v_step` = `YC: NR_STL0/1 CLAMP` `0xf301118c..198` / `0xf311118c..198`), and `3` functions (`0x6395103a`, `0x63951512`, `0x6395162a`).
   - `stripe.left.mode_word` (`0xf3011204`) and `stripe.right.mode_word` (`0xf3111204`) remain honestly `LOCATED`: full 32-bit scan of `av-cam.bin` confirms `0` literal occurrences of `0xf3011204` or `0xf3111204`.

5. **`P2B_yc_pin_handoff` (`3` `DECOMPILED -> SPEC_READY`, `3/3` `SPEC_READY`, `100.00%`):**
   - `yc-pin` (`0x6369ffcc`), `yc-pin.vdf-update` (`0x6371483c`, `7` direct BL callers + `13` live QEMU hits in `E0863`), and `yc-pin.api-wrapper` (`0x636a9900`, `7` BL callers via `0x63c656d6`).

6. **`P9R_residue` (`8` `DECOMPILED -> SPEC_READY`, `10/10` `SPEC_READY`, `100.00%`):**
   - `5` anchors (`loader.global` `0x6435cc38`, `loader.spica_4k_sizes` `0x6435fe90`, `report.tap.format` `0x63f296fe`, `report.noise.format` `0x63f297af`, `report.logger` `0x6393ff0c`) and `3` functions (`0x6398e8a8`, `0x63992540`, `0x63993c14`) alongside `Vol` and `Zoom` (already `SPEC_READY` via `E2128`).

---

## 2. Shard Maturity Summary (Before -> After)

| Shard | Objects | Before (`LOC`/`DEC`/`SPEC`, Maturity) | After (`LOC`/`DEC`/`SPEC`, Maturity) |
| --- | ---: | --- | --- |
| `P1A_spica_core` | 16 | `0 / 15 / 1` (`62.50%`) | `0 / 0 / 16` (`100.00%`) |
| `P1B_ccnr_block` | 26 | `0 / 26 / 0` (`60.00%`) | `0 / 0 / 26` (`100.00%`) |
| `P1C_open_scope` | 1 | `0 / 1 / 0` (`60.00%`) | `0 / 0 / 1` (`100.00%`) |
| `P2A_dual_stripe_split` | 11 | `2 / 9 / 0` (`53.64%`) | `2 / 0 / 9` (`86.36%`) |
| `P2B_yc_pin_handoff` | 3 | `0 / 3 / 0` (`60.00%`) | `0 / 0 / 3` (`100.00%`) |
| `P2C_open_scope` | 0 | `0 / 0 / 0` (`0.00%`) | `0 / 0 / 0` (`0.00%`) |
| `P9R_residue` | 10 | `0 / 8 / 2` (`68.00%`) | `0 / 0 / 10` (`100.00%`) |
| **ALL** | **67** | **`2 / 62 / 3` (`60.75%`)** | **`2 / 0 / 65` (`97.76%`)** |
