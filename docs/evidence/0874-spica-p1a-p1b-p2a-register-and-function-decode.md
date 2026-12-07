# E0874: SPICA P1A, P1B, P2A, and P9R Register and Function Decode

**Date:** 2026-12-07
**Area:** `spica`
**Inputs / Receipts:**
- `av-cam.bin` (`ILCE-6400` 2.00, ORIL base `0x635C6000`, size `16,674,456` B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`)
- Receipt: `artifacts/tests/tier1-spica-e0874/receipt.json`

Offline Thumb-2 disassembly (`capstone 5.0.7`) of `av-cam.bin` across `P1A_spica_core`, `P1B_ccnr_block`, `P2A_dual_stripe_split`, and `P9R_residue`. No camera, USB, service mode, or network access.

---

## 1. `P1A_spica_core` (`0xf3810000`/`0xf3811000` & `0xf3910000`/`0xf3911000`)

Disassembling `SpicaHwAccess` methods (`0x63a1b284..0x63a1bfac`) and `0x63d7070a..0x63d70c00` decodes all 4 `P1A` MMIO pages and 8 `LOCATED` anchors:

- **Control/Kick/IRQ window (`0xf3810000` unit 0 / `0xf3910000` unit 1, `[obj+0x2c]`):**
  - `+0x00`: reset/enable (`0xf` in `0x63a1ba7e`)
  - `+0x04`: stop/clear (`0x8` then `0xf` in `0x63d70b9a..ba6`)
  - `+0x08`: mask/enable (`0xff` in `0x63a1ba84`)
  - `+0x0c`: enable/IRQ mask (`0` or `1` in `0x63a1bef0..f6`; `0xff` in `0x63d70bac`)
  - `+0x10` / `+0x14`: IRQ status read (`0x63a1bd78`, bit `0x100000` completion) and W1C ack (`0x63a1bd7c`), initialized/stopped with `0x00111111` (`0x63a1bab8`, `0x63a1bde6`)
  - `+0x18`: config (`0x00111010` init `0x63a1baec`, `0` stop `0x63a1bdea`, bitfield `0x63a1bf78`)
  - `+0x20`: engine start/kick (`0` stop `0x63a1bae8`/`0x63d70b94`, `1` start `0x63d70b84`)
  - `+0x24`: mode/control (`0x300`/`0x10300 | (mode != 0)` in `0x63a1be3e..52`; bits 8..9 cleared in `0x63a1bbce..dc`)
  - `+0x28`, `+0x30`: `0`/`1` (`0x63a1bae0`, `0x63a1bc24`) and status read (`0x63a1bb32`)
  - `+0x34` / `+0x38`: On the MMIO page, `+0x34` receives `[obj+0x44]` (`0x63a1bbb2`), and `+0x38` receives `(cfg[1] & 1) | ((cfg[2] & 1) << 8)` (`0x63d70b30..3c`). Note that on the `SpicaHwAccess` object itself, `[obj+0x34]` holds `pbl_clkctl` ID (`0x1e` unit 0 / `0x1f` unit 1, passed to `0x63d66df8`/`0x639f22c4`) and `[obj+0x38]` holds `SYSV` slot ID (`0x27` unit 0 / `0x28` unit 1, passed to `0x63d671aa`).
  - `+0x40..+0x78`: ROI/tile geometry (`0x63a1bc7c`, `0x63a1bcec`), `+0xb0/+0xb8/+0xbc`: unit enable flags (`0x63a1babe..ce`, `0x63a1bbc0..c6`), `+0x200..+0x27c`: 32-word LUT (`0x63a1bc4a`, `+0x204/208/244/248`).
  - `+0x100..+0x148`: `0x63d709c4` writes `cfg[0]` at `+0x100`, first Q11 cubic bivariate monomial tuple `(x1, x1^2>>11, x1^3, x1^2 y1, x1 y1, x1 y1^2, y1, y1^2>>11, y1^3)` at `+0x104..+0x124`, and second tuple `(x2, ..., y2^3)` at `+0x128..+0x148` (`+0x148` is the final monomial word).
- **AIF DMA channel window (`0xf3811000` unit 0 / `0xf3911000` unit 1):**
  - `0x63a1b284` pairs `aif_drv` channels `0x35/0x33/0x34` (unit 0) and `0x38/0x36/0x37` (unit 1) with `0x80`-spaced register blocks `0xf3811280/1200/1300` and `0xf3911280/1200/1300`, programmed by `0x63a1b2d2..0x63a1b55e` via `0x639b1198`/`0x639b12bc`.

---

## 2. `P1B_ccnr_block` (`0xf385/0xf395/0xf3a5` & `apl.subfn_block`)

Disassembling `0x63751294..0x63751ff4` (`apl.subfn_block`) completes the 3-bank (`0xf385` / `0xf395` / `0xf3a5`, selected by `r1`/`r0` in `0..2`) APL register map alongside `E0851` and `E0856`:
- `0x63751296..0x6375160a` (`E0851`): `+0x1100..+0x1400` wrapper, six `+0x0200/+0x1000` `bfi` 10-pair byte writers, and 5-block `0x3E0`-byte LUT `memcpy` into `+0x1800/+0x1900/+0x1A00/+0x1B00/+0x1F00`.
- `0x637516bc..0x63751722`: 3-bank writer to `+0x0000` (`+0x24/+0x28/+0xe8/+0xf4`) and `+0x1800` (`+0x10/+0x18/+0x1c/+0x28/+0x2c`).
- `0x63751724..0x63751dea`: 3-bank single-word setters over `+0x0d00` (`+0x00..+0xf8`).
- `0x63751dec..0x63751f96`: four 16-word (`+0x00..+0xfc`) writers to `+0x0e00`.
- `0x63751f98..0x63751fd8`: 3-bank status OR-reader over `+0x0700` (`+0x00 | +0xc8 | +0xcc | +0xd0 | +0xd4 | +0xe8 | +0xec`).

---

## 3. `P2A_dual_stripe_split` (`0x6395103a`, `0xf3011000`, `0xf3111000`)

- **`0x6395103a`** (`UNMAPPED` -> `DECOMPILED`): Dual-stripe `YC: HEAD` diagnostic dumper logging `SNR_0/1` (`0xf3003480..94`/`0xf3103480..94`), `OPB_0/1` (`0xf3003d04..ec`/`0xf3103d04..ec`), `DCL_0/1 Clamp` (`0xf300318c..a8`/`0xf310318c..a8`), `ZDL_0/1 Offset` (`0xf3003380`/`0xf3103380`), and `CHO_0/1` (`0xf3003c80..90`/`0xf3103c80..90`) via `0x6393ff0c`.
- **`0xf3011000` / `0xf3111000`** (`LOCATED` -> `DECOMPILED`): Decoded via `0x63951512`/`0x6395162a` (`E0869`: `0xf301118c..198` = `YC: NR_STL0 CLAMP`, `0xf311118c..198` = `YC: NR_STL1 CLAMP`).
- **`0xf3011204` / `0xf3111204` (`stripe.left.mode_word` / `stripe.right.mode_word`)**: Remain `LOCATED` — a full 32-bit literal scan of `av-cam.bin` finds zero literal references to `0xf3011204` or `0xf3111204` (only `0xf301118c/1198` and `0xf311118c/1198` appear in `0xf3011xxx`/`0xf3111xxx`).

---

## 4. `P9R_residue` (`0x6393ff0c`, `0x6398e8a8`, `0x63992540`, `0x63993c14`, `0x6435cc38`, `0x6435fe90`)

- **`0x6393ff0c` (`report.logger`)**: Variadic formatter (`vsnprintf` `0x63abea24` into `0x81`-B stack buffer, clamped to `<= 0x80` B). Unconditionally emits message class `1` to `0x6393f794`, and emits class `3` while `[0x6435c268] < 0x9ff0 - len` (incrementing `[0x6435c268]` by `len + 0x10`).
- **`0x6398e8a8` (`loader.global` `0x6435cc38` & `loader.spica_4k_sizes` `0x6435fe90`)**: Selects four `/usr/sabin/spica_musashi_mov_*` tap filenames (`mov_4k`, `mov_interlace`, or `mov`) with sizes `48000` (`0xbb80`) and `40000` (`0x9c40`). When `([GOT[0x623c]+0x1c] & 0x10) != 0 || [GOT[0x623c]+0x1f] == 0xd`, writes `(48000, 40000, 48000, 40000)` as four `uint16` halfwords to `GOT[0x3eb0] + 0x3258` (`0x6435cc38 + 0x3258 = 0x6435fe90`).
- **`0x63992540`**: Computes `zoom = (float)[r0+0x768] / (float)[r0+0x76c]` and `zoom_th = (float)[GOT[0x9a34]+0x11c] * 0.015625f`, sets `tap_step = (zoom < zoom_th) ? 1 : 2` at `[r4]`, logs `YC: SA SPICA TapStep:%d, Zoom:%f, ZoomTH:%f, [Zoom]%d/%d` (`0x63f296fe`) via `0x6393ff0c` when `[GOT[0x623c]+0x11] == 0xb`, and copies `/usr/sabin/spica_musashi_dualrec_*` paths with size `48000`.
- **`0x63993c14`**: Computes normalized blend factor `s18` between `1.0`, `zoom_th`, and `2.0` (logging out-of-range warnings via `0x6393ff0c`), reads `noiseY`/`noiseC` counts via `0x63d40d20` + `0x63948988`, and logs `zoom`/`noiseY`/`noiseC` (`0x63f297af`) via `0x6393ff0c` when `[GOT[0x623c]+0x11] == 0xb`.
