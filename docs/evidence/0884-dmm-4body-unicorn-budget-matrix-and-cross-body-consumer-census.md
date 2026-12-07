# E0884: 4-Body `dmm.ko` Unicorn Allocator Budget Matrix & Cross-Body Consumer Census (`D2B`: `379/592 SPEC_READY`, `213/592 DECOMPILED`, `86.11%`)

**Date:** 2026-12-07
**Area:** `dmm-idt` (`DMM42`, `DMM43`, `F01`, `F03`)
**Inputs / Receipts:**
- `ILCE-6400` 2.00 `dmm.ko` (`c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f`, 84,896 B) + `setting/DmmConfig.bin` (`3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd`, 77,108 B, 592 unit rows) + `av-cam.bin` (`ORIL` base `0x635c6000`) + `nflasha15_unpacked/lib/libObj.so`
- `ILCE-7M3` 4.04 `dmm.ko` (`f0df6a0e335e8a1bf71c01b9a7d1caeefdb8c7353f96ec8c699a0b3c8d6e1ae6`, 83,320 B) + `setting/DmmConfig.bin` (`3de50aead57d7ceb4d39e0ba75073d0c8c316707d65cbeb42c46faa326685262`, 76,524 B, 588 unit rows) + `av-cam.bin`
- `ZV-1` 2.01 `dmm.ko` (`845bad66157b4c3792b0f1d0445a871fd8bff7dc29ad2c8e8e3c8d6c17802d0c`, 85,588 B) + `setting/DmmConfig.bin` (`9e9e53a789b20bdb7a648e10d99e11a299643811f181aa463f6a6f8aed74e3c7`, 79,232 B, 605 unit rows) + `av-cam.bin`
- `ZV-E10` 2.03 `dmm.ko` (`7c5e7a64ebf6f5e7ed22b33e09810d9854ed905b309def78792b69de82bd62d4`, 85,588 B) + `setting/DmmConfig.bin` (`7dbc9e7b7633fd49f11b68a8d10462cc75c9b48f43f81885e1cdb66870f896fd`, 78,120 B, 610 unit rows) + `av-cam.bin`
- `ILCE-7C` 2.03 `av-cam.bin` (`artifacts/a7c-203-inputs/av-cam.bin`, 17,398,676 B)
- Receipt: `artifacts/tests/tier1-dmm-e0884/receipt.json` (`sha256: 4e2530ccb296041012ee999bd64f1ec1b8b0cd3c3d1d5f79e176759e40dab8a2`)

---

## 1. Cross-Body, CFG/3-Hop & Descriptor-Table Consumer Hunt (`+59 SPEC_READY`, `320 -> 379`)

Using forward basic-block CFG reaching-definitions analysis (preserving ARM callee-saved `r4..r11` across `bl`/`blx`, plus `b -> bl` tail-merge resolution) and verified `.rodata`/`.data` DMM descriptor tables across 5 bodies (`ILCE-6400`, `ILCE-7M3`, `ZV-1`, `ILCE-7C`, `ZV-E10`) and `libObj.so`, **`59`** previously `LOCATED` `D2B` units are newly verified with both `DmmConfig.bin` budget and binary consumer evidence and promoted to **`SPEC_READY` (`1.00`)**:

1. **5-Body `av-cam.bin` `AllocNew` & DMM Wrapper CFG Hunt (`21` units):**
   - `AllocNew` (`0x78`-byte IPC, `0x55` tag) clusters across all 5 bodies (`ILCE-6400` `0x63940284..0x63941344`, `ILCE-7M3` `0x6396ae2c..0x6396b678`, `ZV-1` `0x6398b5d4..0x6398c694`, `ILCE-7C` `0x63986b44..0x63987c04`, `ZV-E10` `0x6396fb34..0x63970bf4`) plus verified DMM wrappers (`0x639bae00`, `0x63c13d48`, `0x63c16054`, `0x63b1c290` / `0x63dac56c`, `0x63aca7bc` / `0x63ac9134` / `0x63ab1938`) resolve:
     - `0x14a`, `0x196`, `0x1ee`, `0x1fd`, `0x201` (`0x639ae0a6 -> 0x63940720`), `0x240` (`ILCE-7M3` `0x6380d718 -> 0x6396ae2c`), `0x28d` (`0x63b12670 -> 0x63dac56c -> 0x63b1c290 -> 0x63940284`), `0x347`, `0x34c`, `0x34d`, `0x34e`, `0x365`, `0x36b`, `0x36c`, `0x36f`, `0x370`, `0x371`, `0x37d`, `0x37e`, `0x37f`, `0x386`, `0x3aa` (`0x63b04cc4 -> 0x63dac56c`), and `0x94c69` (`0x6383e914 -> 0x63940284`).
     - (Note: `0x636c8f34` logger `r3` hits, `libmprctrl.so` `.rodata` resolution table `0x26720`, `0x63c154f4` debug logger, and `0x63b20106`/`0x63b20154` assert line numbers were explicitly audited and excluded.)
2. **`ILCE-6400` `libObj.so` `b -> bl` Tail-Merged DMM Callers (`5` units):**
   - `0x9640c8` (`r1` = `unit_type` via `b #0x9644e6 -> bl #0x9640c8`): `0x145` (`0x9644a4`), `0x22d` (`0x96445c`), `0x50b58` (`0x9644ba`), `0x50b79` (`0x96448c`).
   - `0x50d2e0` (`r1` = `unit_type`, `bic r5, r6, #0x70000000`): `0x200` (`0x2d5706`).
3. **`av-cam.bin` `0x28`-Byte Video/Stream DMM Descriptor Table (`28` `LOCATED` units, `26` net new) & `0x38`-Byte/`0x63e2e880` Tables (`5` units):**
   - `0x63e29e68..0x63e2aa48` (`0x28`-byte stride, co-located with `17` `SPEC_READY` units including `0xd4..0xd7`, `0xf7..0xf8`, `0x320`, `0x321`, `0x323`, `0x328`, `0x329`, and replicated across `ILCE-7M3` `0x63e39a7c`, `ZV-1` `0x63ea0f14`, `ILCE-7C` `0x63eab3d0`, `ZV-E10` `0x63e90048`) adds `28` `LOCATED` units (`0x23e`, `0x23f`, `0x240`, `0x305..0x308`, `0x30f`, `0x310`, `0x312..0x318`, `0x31e`, `0x322`, `0x32a`, `0x32e`, `0x335`, `0x33d`, `0x352..0x357`; `0x240` and `0x318` overlap with items above).
   - `0x64525f80..0x64527260` (`0x38`-byte DMM descriptor table) adds `0x187`, `0x18a`, `0x1b0`, `0x318`.
   - `0x63e2e880` table adds `0x303`.

*(macOS QEMU `snap-media-ready` multi-mode `/proc/udm/dmm_units` capture across Shooting/MENU/Playback/Movie was also executed and observed the same 37 already-`SPEC_READY` baseline units.)*

---

## 2. Full 4-Body `dmm.ko` Unicorn Allocator Budget & Rule-0..63 Matrix (`+213 DECOMPILED`, `0 LOCATED` in `D2B`)

Original `dmm.ko` (`dmm_ext_tbl_Init`, `dmm_unit_tbl_Init`, and inner `dmm_ext_ctrl_AllocExtent` helper `0xa658` / `0xa484` / `0xa7ac`) was executed in Unicorn (`DmmConfigProbe`) over all 4 staged `DmmConfig.bin` files:
- `ILCE-6400` 2.00: 592 units (`0xa658` on `0x4d`: rule 0 -> `-25601` in 312 insns; rule 5 -> `-257` in 1,845 insns)
- `ILCE-7M3` 4.04: 588 units (`0xa484` on `0x4d`: rule 0 -> `-25601` in 312 insns; rule 5 -> `-257` in 1,229 insns)
- `ZV-1` 2.01: 605 units (`0xa7ac` on `0x4d`: rule 0 -> `-25601` in 305 insns; rule 5 -> `-257` in 2,193 insns)
- `ZV-E10` 2.03: 610 units (`0xa7ac` on `0x4d`: rule 0 -> `-25601` in 312 insns; rule 5 -> `-257` in 1,845 insns)

For all `213` remaining unattributed `D2B` units, `receipt.json` records the Unicorn-decoded extent chain, 64-bit Rule-0..63 activation bitmask, leaf byte allocation budget, and 4-body presence/size parity, promoting all `213` from **`LOCATED` (`0.25`) -> `DECOMPILED` (`0.60`)** with `"owner unattributed statically; 4-body dmm.ko Unicorn budget/rules decoded"`. `D1A` (`idt-header-words`, `idt-section-directory`) remains honestly `LOCATED` (`50.00%`).

---

## 3. Shard Maturity Summary (Before -> After)

| Shard | Items | Before (`LOC`/`DEC`/`SPEC`, Maturity) | After (`LOC`/`DEC`/`SPEC`, Maturity) |
| --- | ---: | --- | --- |
| `D1A` | 3 | `2 / 0 / 1` (`50.00%`) | `2 / 0 / 1` (`50.00%`) |
| `D1B` | 3 | `0 / 0 / 3` (`100.00%`) | `0 / 0 / 3` (`100.00%`) |
| `D1C` | 1 | `0 / 0 / 1` (`100.00%`) | `0 / 0 / 1` (`100.00%`) |
| `D2A` | 20 | `0 / 0 / 20` (`100.00%`) | `0 / 0 / 20` (`100.00%`) |
| `D2B` | 592 | `272 / 0 / 320` (`65.54%`) | `0 / 213 / 379` (`85.61%`) |
| `D2C` | 4 | `0 / 0 / 4` (`100.00%`) | `0 / 0 / 4` (`100.00%`) |
| `D9R` | 1 | `0 / 0 / 1` (`100.00%`) | `0 / 0 / 1` (`100.00%`) |
| **ALL** | **624** | **`274 / 0 / 350` (`67.07%`)** | **`2 / 213 / 409` (`86.11%`)** |
