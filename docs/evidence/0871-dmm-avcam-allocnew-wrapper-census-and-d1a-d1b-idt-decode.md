# E0871: `ILCE-6400` `av-cam.bin` `AllocNew` C++ Wrapper Census (`D9R`/`D2B`) and `D1A`/`D1B` `IDT_CAM` / `0xF30317C4` Decode

**Date:** 2026-12-07
**Area:** `dmm-idt` (`U-07`–`U-12`, `F02`)
**Inputs / Receipts:**
- `ILCE-6400` 2.00 `av-cam.bin` (`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`)
- `ILCE-7M3` 4.04 `av-cam.bin` (`e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7`)
- Receipt: `artifacts/tests/tier1-dmm-e0871/receipt.json` + `artifacts/tests/tier1-dmm-e0871/allocnew_resolved.json`

---

## 1. `ILCE-6400` `AllocNew` (`0x63940284`) + C++ Wrapper (`0x63940be4`) Census (`D9R` & `D2B`)

Scanning all Thumb-2 `BL` sites in `ILCE-6400` `av-cam.bin` (`90d515cf...`) discovers the `ILCE-6400` C++ `AllocNew` wrapper **`0x63940be4`** (calling `0x63940284` at `0x63940bfa` with `47` `BL` callers — matching the exact 47-caller wrapper pattern on `ILCE-7M3` `0x6396b78c` and `ILCE-7C` `0x639874a4` from `E0864`):
- Across `33` direct `BL 0x63940284` callers and `47` wrapper `BL 0x63940be4` callers, Capstone constant evaluation resolves **`35` distinct DMM unit IDs**, **`25` present in `D2B_dmm_opengate_budgets.json`**.
- Integrating these consumer call sites promotes **`23` additional `D2B` units to `DECOMPILED`**, bringing `D2B` to **`62 DECOMPILED, 530 LOCATED, 0 UNMAPPED`**.
- Promotes `D9R` (`avcam-allocnew-0xe0b00-negative`) to `DECOMPILED`, pairing `E0847`'s 33-site direct negative with `E0871`'s full 47-caller wrapper census.

---

## 2. `D1B` `0xF3030000` / `0xF30317C4` & `D1A` `IDT_Init` Decode (`ILCE-6400` & `ILCE-7M3`)

Scanning both `av-cam.bin` images for `0xF30317C4`, `0xF3030000`, and `"[IDT]: IDT : Init NG : address = %x"`:
- **`0xF3030000` (`D1B` `rcraw-page`):** `9` literal-pool references in `ILCE-6400` (`0x63778e20..0x63779278`) and `9` in `ILCE-7M3` (`0x6379d6a0..0x6379dc04`).
- **`0xF30317C4` (`D1B` `rcraw-idt-register`):** `5` literal pools in `ILCE-6400` (`0x63b2af74`, `0x63b2c684`, `0x63b2c864`, `0x63b37f54`, `0x63b3aa70`) and `5` in `ILCE-7M3` (`0x63b3eb5c`, `0x63b46038`, `0x63b46218`, `0x63b51a44`, `0x63b52d78`), including both the `str r0, [r3]` write (`0x63b3aa3e` / `0x63b52d46`) and `ldr r3, [r3]; str r3, [r4]` read-back (`0x63b37f46`).
- **`vph-ch51-buffers` (`0x14E90000`/`0x14FBC000`):** Verified via `E0796`, `E0864`, `E0866` (`0038`/`0039` under root `0005`), and `E0870` (`dmm_units` `h=0x0479`). `D1B` advances to **`3/3 DECOMPILED`**.
- **`IDT : Init NG` (`D1A` `idt-load-pa`):** Located at `0x63f774df` (`ILCE-6400`) / `0x63f86c06` (`ILCE-7M3`); `0x63b41356..0x63b4138c` loads `r0 = [r4]` (`0x20152000`), calls validator `0x63b41270`, and logs `Init NG` on `-1` (`0x63b4137e`).

---

## 3. Boundaries

- Offline ARM/Thumb static disassembly of `ILCE-6400` 2.00 and `ILCE-7M3` 4.04 `av-cam.bin`; `idt_cam.bin` section payloads (`D1A` `idt-header-words`, `idt-section-directory`) stay `LOCATED`.
