# E0870: Exhaustive 592-Unit `DmmConfig.bin` Census, 4th-Body `ILCE-7M3` 4.04 Parse (`F01`), Live QEMU `/proc/udm/dmm_units`, and `dmm.ko` Allocator Decode

**Date:** 2026-12-07
**Area:** `dmm-idt` (`U-07`, `U-08`, `U-09`, `U-12`, `F01`, `F03`)
**Inputs / Receipts:**
- `ILCE-6400` 2.00 `dmm.ko` (`c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f`) + `DmmConfig.bin` (`3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd`)
- `ILCE-7M3` 4.04 `dmm.ko` (`f0df6a0e335e8a1bf71c01b9a7d1caeefdb8c7353f96ec8c699a0b3c8d6e1ae6`) + `DmmConfig.bin` (`3de50aead57d7ceb4d39e0ba75073d0c8c316707d65cbeb42c46faa326685262`)
- QEMU snapshot `artifacts/qemu-a6400/snap-media-ready` -> `artifacts/tests/tier1-dmm-e0870/live_dmm_units.txt` (`13,373` B)
- Receipt: `artifacts/tests/tier1-dmm-e0870/receipt.json`

---

## 1. Exhaustive 592-Unit `DmmConfig.bin` Parse & 4th-Body `ILCE-7M3` 4.04 Matrix (`F01`)

Running `tools.research.dmm_bodies` (original `dmm_ext_tbl_Init` and `dmm_unit_tbl_Init` in Unicorn) across `ILCE-6400` 2.00 and `ILCE-7M3` 4.04 for all `592` `D2B` units:
- **`ILCE-7M3` 4.04 (`f0df6a0e...` / `3de50aea...`):**
  - `dmm_ext_tbl_Init = 0` (`1,015,372` insns, cursor `66,260`); `dmm_unit_tbl_Init = 0` (`209,952` insns, cursor `76,524`).
  - `364` headers (`1` root + `363` extent headers), `588` unit records, `204` header parent links + `159` leaf parent links (`0` unresolved).
  - `789` unit refs -> `1,806` root-terminating chains (`28,733` rule-specific paths, max depth `10`, `0` cycles, `21` unresolved config refs), `16` distinct rule bytes matching `ILCE-6400`.
- **All `592` `ILCE-6400` `D2B` units mapped (`0 UNMAPPED` remaining in `D2B`):** Every unit row now carries its configured extent chain, Rule-0/Rule-5 eligibility, and active rule count (`19` config-unresolved refs preserved explicitly).

---

## 2. Live QEMU `/proc/udm/dmm_units` Readback (`55` Rows, `37` Unit Types)

Reading `/proc/udm/dmm_units` and `/proc/udm/dmm_units2` from `snap-media-ready` observes `55` active handles across **`37` distinct unit types** (all `37/37` present in `D2B`), including:
- `0x4092e` (`h=0x041c` `0x23a80000` `0x96000` + `h=0x0420` `0x23b16000` `0x96000`, `002b/002c < 0008`),
- `0x280` (`h=0x0417` `0x202e0000` `0x02000000`, `0028 < 0008`),
- `0x296` (`h=0x0479` `0x14e90000` `0x10a400`, `01b2 < 0038 < 0005`),
- `0xe0b00` (`h=0x0477`, `h=0x047a`, `h=0x047f` at `0x10971700/2700/3700`, `0x1000` B each, `< 00b1 < 0004`).
Combined with `0x274` and `0x276` (`E0148`), **`D2B` advances to `39 DECOMPILED, 553 LOCATED, 0 UNMAPPED`**.

---

## 3. `dmm.ko` Rule & Extent Allocator (`0xb25c`, `0xb6fc`)

Capstone ARM disassembly of `dmm.ko`:
- **`dmm_ext_ctrl_SetAllocRule` (`0xb25c`):** Manages an 8-slot rule stack (`cmp r1, #7; bgt #0xb2f0`): `mode=0x100` pushes rule `0..63`, `mode=0x101` pops, `mode=0` clears (`0xa1fc`).
- **`dmm_ext_ctrl_AllocExtent` (`0xb6fc`):** Validates rule (`0xb724`), invokes `0xa658` (`header[0x10+rule]` check & parent walk), writes allocated extent pointer to `[r5]` (`0xb754`), and commits (`0xa058`).

---

## 4. Boundaries

- Live `/proc/udm/dmm_units` reflects idle live-view QEMU (`snap-media-ready`); physical active Open Gate / 10-bit / UVC free-margin headroom remains open (`F03`).
