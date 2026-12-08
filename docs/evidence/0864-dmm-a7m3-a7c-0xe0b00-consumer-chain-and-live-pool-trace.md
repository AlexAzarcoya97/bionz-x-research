# E0864: DMM `0xE0B00` Requesting Consumer (`sds_face_mem`), Causal Chain on `sony-a7m3`, and `sony-a7c` / `sony-a6400` Live Shooting-Screen Traces

- **Status:** verified-offline (ARM Thumb-2 static disassembly + QEMU `sony-a7c` / `sony-a7m3` / `sony-a6400` `libtcg_trace.so` & observer-free `LOGB`)
- **Date:** 2026-12-07
- **Scope:** Tier 1 `#dmm-ko` / `#idtdmm` (`U-07`–`U-12`, `F02`, `F03`)
- **Inputs (SHA-256):**
  - `ILCE-7M3` 4.04 `av-cam.bin`: `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7`
  - `ILCE-7C` 2.03 `av-cam.bin`: `0c77df5708ce672306a431ec26f4bce41765598b487402fe32eb887f3169c3b9`
  - `ILCE-6400` 2.00 `av-cam.bin`: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Receipts:** `artifacts/tests/tier1-dmm-e0864/receipt.json`, `artifacts/tests/tier1-dmm-e0864/wizard_dmm_results.json`

---

## 1. Static Requesting Consumer of `0xE0B00` (`ILCE-7M3` 4.04 & `ILCE-7C` 2.03)

1. **[C] Why `E0847` missed `0xE0B00` callers:**
   - Neither `ILCE-7M3` 4.04 (`0x6396ae2c`, `40` direct `bl` sites) nor `ILCE-7C` 2.03 (`0x63986b44`, `37` direct `bl` sites) passes `0xE0B00` at a direct `bl AllocNew` call site. Instead, both images route `0xE0B00` through a C++ `AllocNew` wrapper (`0x6396b78c` on `ILCE-7M3`, `0x639874a4` on `ILCE-7C`, `47` `bl` sites each).
2. **[C] Exact `0xE0B00` sites and `sds_face_mem` consumer:**
   - Both bodies have `4` wrapper callers with literal `0xE0B00` (`ILCE-7M3`: `0x6392f892`, `0x6392f8ac`, `0x6392f8da`, `0x6395751e`; `ILCE-7C`: `0x63936d9a`, `0x63936db4`, `0x63936de2`, `0x6396ff2a`).
   - At `0x639574e4` (`ILCE-7M3`) / `0x6396fef0` (`ILCE-7C`), the `sds_face_mem` allocator passes `(r0=sp+0x224, r1=0xE0B00, r2=1, r3=0, [sp]=5)` (`AllocRule = 5`) to `0x6396b78c` / `0x639874a4`. When non-zero is returned, it branches to `"Can't get sds face mem"` (`0x63f20b02` / `0x63fa608f`).
3. **[C] Causal chain for `E0796` (`U-10`):**
   - In healthy live view, `sds_face_mem` allocates unit `0xE0B00` every frame from extent `0xE4`'s single `1 MiB` (`ILCE-7M3`) / `2 MiB` (`ILCE-6400`) leaf (`E0796`/`E0847`). When `liro-kliro_80` takes the `0x637C6B6E` fault without `IDT_REG_READBACK=1`, frame sync (`ImageParam_Sync.cpp:203` / `VD_Post`) stalls and fails to release prior `0xE0B00` handles, exhausting extent `0xE4`'s leaf and triggering `ERR_DMM_RET_CODE!: -1, 0xe0b00` + `Can't get sds face mem`.

---

## 2. Live QEMU Shooting-Screen Traces (`sony-a7c`, `sony-a7m3`, `sony-a6400`)

| Body / Machine | `[VPH] ch51` Live View | `AllocNew` Total Hits | `0x000E0B00` Hits | `sds_face_alloc` Hits | `sds_face_err` Hits | `LOGB` `ERR_DMM 0xe0b00` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **`sony-a7c`** (FW 2.03, `U-11`) | `0x16a00000`/`0x16b2c000`, `lines=570`, `en144=0x1000233` | `188` | `164` | `84` | **`0`** | **`0`** |
| **`sony-a7m3`** (FW 4.04, `U-10`, `IDT_REG_READBACK=1`) | `0x14e90000`/`0x150e8000`, `lines=684`, `en144=0x1000233` | `91` | `66` | `48` | **`0`** | **`0`** |
| **`sony-a6400`** (FW 2.00, `snap-ready`, `6.524 s`) | `en144=0x1000233` | `110` | `110` | — | — | — |

- **[C] First direct `sony-a7c` observation (`U-11`):** After dismissing the `E0794` initial wizard into `[VPH] ch51` shooting live view, `sony-a7c` executes `AllocNew(0x000e0b00)` every frame (`164` times, `84` from `sds_face_alloc` `0x6396ff2a`) with `0` `sds_face_err` hits and `0` `ERR_DMM_RET_CODE` / `0xe0b00` lines in `LOGB` (`4,685,824` B). Because `nflasha15` `DmmConfig.bin`/`dmm.ko` are absent on FW 2.03 and full capture remains blocked (`qemu-a7c:F2`), `U-11` moves from `untouched` -> `partial`.
- **[C] `U-07`–`U-09`, `U-12` (`dmm-ko` live pools):** Live QEMU `AllocNew` traces confirm per-frame `0xE0B00` Rule-5 allocation alongside `E0852` static ceilings, while physical `/proc/udm/dmm_extents` free occupancy headroom remains open (`dmm-idt:F03`).
