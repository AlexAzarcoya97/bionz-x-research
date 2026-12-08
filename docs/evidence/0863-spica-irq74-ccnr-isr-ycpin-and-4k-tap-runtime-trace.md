# E0863: SPICA/CCNR `IRQ 74`/`IRQ 75` ISRs (`0x637522d0`/`0x63752344`), `0x64351e44` Runtime Struct Copy (`0x63d3d5da`), and Multi-Body `YC_PIN` Scan

- **Status:** verified-offline (QEMU `sony-a6400` `libtcg_trace.so` + ARM Thumb-2 disassembly + 3-body static scan)
- **Date:** 2026-12-07
- **Scope:** Tier 1 `#spica` (`U-04` / `F03`, `U-05` / `F01`, `U-06` / `F02` & `F04`)
- **Inputs (SHA-256):**
  - `ILCE-6400` 2.00 `av-cam.bin`: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
  - `ILCE-7M3` 4.04 `av-cam.bin`: `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7`
  - `DSC-ZV1` 2.01 `av-cam.bin`: `48db9510ba1ae2e21b68b2db932755de1e6b83c47f6be084e18eddacd85912aa`
- **Receipts & Traces:**
  - `artifacts/tests/tier1-spica-e0863/receipt.json`
  - `artifacts/tests/tier1-spica-e0863/tcg-liveview-2/trace.jsonl` (`346` events on `snap-media-ready`)
  - `artifacts/tests/tier1-spica-e0863/movie-trace-run/trace.jsonl` (`3,612` events across `cxd90045.ccnr`, `cxd90045.f381`, `cxd90045.aif`)

---

## 1. `U-06` / `F02` Closed: Parameterized `IRQ 74` / `IRQ 75` CCNR ISRs (`0x637522d0`, `0x63752344`)

1. **[C] Live QEMU `cxd90045.ccnr` (`0xF3850000`) & `cxd90045.f381` (`0xF3810000`) MMIO trace:**
   - Resuming `sony-a6400` (`MOVIE_CODEC_HLE=1`) through live view + movie trigger produced `2,301` `cxd90045.ccnr` events (`0x6374f916..0x63751516`) and `527` `cxd90045.f381` events (`0x639afa2c..0x639afe0a`, `0x63a1ba7e..0x63a1be52`, `0x63d709cc..0x63d70b84`).
   - Specifically, `0x6375127e` enabled `0xF3850614 = 0x1` (`irq_en`), `0x6375002a` pulsed `0xF3850500 = 0x1 -> 0x0` (CCNR kick), and `0x63751256` on CPU 2 read `0xF3850610 = 0x1` (`irq_st`).
2. **[C] Disassembly of `0x637522d0` (Unit 0 `IRQ 74` ISR) and `0x63752344` (Unit 1 `IRQ 75` ISR):**
   - `0x637522d0` calls `0x63751240(unit=0)` (reads `0xF3850610` at `0x63751256`), optionally logs `0xF3850604` via `0x637511c4`, W1C-clears `0xF3850610` via `0x63751218(r4, unit=0)`, tests error bits `r4 & 0x0f000000` (`err = 0/1`), and invokes two registered callbacks (`cb1(err, 0)` and `cb2(err)`).
   - `0x63752344` executes the identical sequence for Unit 1 (`r0 = 1`, `0xF3950610`/`0xF3950604`).
   - Meanwhile `0x63d709c4` programs the SPICA bivariate polynomial coefficients (`x`, `y`, `x^2`, `y^2`, `xy`, `x^3`, `y^3`, `x^2y`, `xy^2`) into `0xF3810100..0xF3810128`.
   - `spica:F02` is closed; `U-06` retains `verdict = "partial"` because sharpening control, chroma placement, and reference frame assignment (`F04`) remain open and `cxd90045-ccnr` is a test-pattern HLE.

---

## 2. `U-05` / `F01`: `0x64351e44` Is Read Every Frame by Struct-Copy `0x63d3d5da`

- **[C]** On `snap-media-ready` (`4.532 s`, `346` events), `0x639295a0` (`tap4k`) hit `13` times (`r7 = 0x64351e44`, `lr = 0x63920ecf`), writing `0x04351e44..0x04351e50` (`0`s in live view, matching `pa_04351e40_hex` during movie mode).
- **[C]** Watchpoint `mem=0x04351e40:0x04351e58` caught `0x63d3d5da` (`add.w r3, r5, #0x5a0; adds r3, #0xc; ldm r3, {r0, r1, r2, r3}; stm.w r6, {r0, r1, r2, r3}` with `r5 = 0x64351898`, so `r5 + 0x5ac = 0x64351e44`) copying all `16` bytes every frame right after `0x639295a0` stores them, plus readers of `0x64351e54` at `0x639026f4`, `0x63923d10`, `0x63923e30`, `0x6392985e` (`[r7, #0xf50]`), and `0x6392c33a`.
- This explains why `E0846`'s `+0xf40..+0xf4f` displacement census saw zero direct readers: `0x63d3d5da` copies the 16-byte record via `r5 + 0x5ac` (`0x64351898 + 0x5ac`).

---

## 3. `U-04` / `F03`: Runtime `VphUpdateYuvCall` (`0x6371483c`) & 3-Body `YC_PIN` Parity

- **[C]** On `snap-media-ready`, `VphUpdateYuvCall` (`0x6371483c`) fired `13` times on CPU 3 (`lr = 0x63710ad9`, passing DMM buffer `0x1096c700`, `0x1096e700`, `0x10970700`...), while `0x6369ffcc` (`STATE_YC_PIN_WAITING`) and `0x636a9900` (`ApiYcPin`) had `0` hits in live view.
- **[C]** Extending `E0845` to the newly staged `ILCE-7M3` 4.04 (`e1b0f84e...`) and `DSC-ZV1` 2.01 (`48db9510...`) `av-cam.bin` images confirms `10` exact `YC_PIN` occurrences (`70` and `75` case-insensitive `yc_pin`/`ycpin` hits) vs `10` exact (`71` near) on `ILCE-6400`.
