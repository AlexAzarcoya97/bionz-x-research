# E0866: Live QEMU `/proc/udm/dmm_extents` Occupancy, `dmm.ko` `MakeHandle`/`Open` ABI (`D2C`), and `D1C` `idt-init-vs-dfe` Independence

**Date:** 2026-12-07
**Area:** `dmm-idt` (`U-07`, `U-08`, `U-09`, `U-12`)
**Inputs / Receipts:**
- QEMU snapshot: `artifacts/qemu-a6400/snap-media-ready` (`sony-a6400`, `MOVIE_CODEC_HLE=1`, `CODEC_LIMITS=1`, `STILL_CAPTURE=1`)
- `dmm.ko` (`firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko`, `84,896` B)
- Receipt: `artifacts/tests/tier1-dmm-e0866/receipt.json` + raw `/proc/udm/*` capture `artifacts/tests/tier1-dmm-e0866/idle_udm.txt` (`43,003` B)

---

## 1. Live QEMU `/proc/udm/dmm_extents` Pool Occupancy (`U-07`, `U-08`, `U-09`, `U-12`)

Resumed `artifacts/qemu-a6400/snap-media-ready` on macOS QEMU v11.1.3 and read `/proc/udm/dmm_info`, `/proc/udm/dmm_rule`, and `/proc/udm/dmm_extents`:
- **`/proc/udm/dmm_info`:** `dmm is active`, `dmm ver : May 27 2019(14:15:31)`, `config ver : for ilc8g-astra 2019/02/18 09:50:12`.
- **`/proc/udm/dmm_rule`:** `[0000] < ffff < ffff < ffff < ffff < ffff < ffff < ffff` (Rule 0 active in idle live view).
- **`/proc/udm/dmm_extents`:** `326` total rows (`25` root extents `parent == 0000`):
  - `root 0004` (`0x001d`, `0x10000000`, `64.00 MiB`): **`60.87 MiB` allocated (`86` children), `3.12 MiB` free split** (includes live row `00cc` for unit `0x00000274` at `0x10b1b900`, size `0x240`).
  - `root 0005` (`0x04ec`, `0x14000000`, `96.00 MiB`): **`88.85 MiB` allocated (`111` children), `5.32 MiB` free split**.
  - `root 0008` (`0x0021`, `0x20200000`, `60.00 MiB`): **`59.44 MiB` allocated (`26` children), `0.56 MiB` free split**.
  - `root 0015` (`0x0022`, `0x3e000000`, `32.00 MiB`): **`11.81 MiB` allocated (`18` children), `20.01 MiB` free split**.
  - `root 0003` (`0x000f`, `0x0a000000`, `96.00 MiB`) & `root 0013` (`0x0010`, `0x24000000`, `384.00 MiB`): `0` children (unsplit in idle QEMU live view).

---

## 2. `dmm.ko` `MakeHandle` / `Open` ABI (`D2C` — `4/4` `DECOMPILED`)

Disassembled `.text` (`file +0x34`) of `dmm.ko` using Capstone (`CS_ARCH_ARM, CS_MODE_ARM`):
- **`dmm_unit_ctrl_MakeHandle` (`0x94c8`):** Packs `(unit_index, gen)` into a 16-bit handle via `bfi`/`ubfx`:
  - `bits[9:0]` = `unit_index[9:0]` (`0x94dc`)
  - `bit[15]` = `unit_index[10]` (`0x94e8`–`0x94ec`)
  - `bits[14:10]` = `gen[4:0]` (`0x94f8`)
  - Verified against all `D2C` handles: `0x0417` -> `idx=23, gen=1` (`0x280`), `0x08cd` -> `idx=205, gen=2` (`0x274`), `0x08d0` -> `idx=208, gen=2` (`0x276`), `0x041c` -> `idx=28, gen=1` (`0x4092e`), `0x0420` -> `idx=32, gen=1` (`0x4092e`).
- **`dmm_unit_ctrl_Open` (`0x88e8`):** Resolves `idx` (`< 0x580`) and `gen` into the `0x150`-byte unit slot (`+0xb20`), validates `[unit+0xb23] == uxtb(gen)` (returning `-0x205` on mismatch), validates state `1`/`2` and open count `[unit+0xb21]`, and writes `[unit+0xb26]` extent `(base+off, size)` `8`-byte pairs to the caller buffer.

---

## 3. `D1C` `idt-init-vs-dfe` Boundary (`1/1` `DECOMPILED`)

Cross-referencing `E0795:ilce-7m3` `run36` vs `run37` proves `IDT : Init NG : address = 20152000` and `pollingWait_Denali_060 : polling timeout. ID=1` are **independent prerequisites**:
- `pollingWait_Denali_060` (`0x637A68C4`) is driven by DFE DDR low-power handshake `0x637A75B8` (via `0x63CE60D8`/`0x63CE557A`) and clears under `dfe-ddr-lp=on` (`run36`) while `IDT : Init NG` still fires.
- `IDT : Init NG` clears independently when `sabin/idt_cam.bin` is loaded at PA `0x20152000` (`run37`).

---

## 4. Boundaries

- Live `/proc/udm/dmm_extents` was captured in idle QEMU live view (`snap-media-ready`); physical active Open Gate / 10-bit / UVC free-margin headroom remains a physical camera verification step (`F03`).
