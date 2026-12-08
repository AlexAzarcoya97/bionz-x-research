# E0878: DMM / IDT Wave 2 Contract Consolidation (`DECOMPILED -> SPEC_READY`, `55.29%`)

**Date:** 2026-12-07
**Area:** `dmm-idt` (`DMM40`, `F03`)
**Inputs / Receipts:**
- Consolidated verification receipt: `artifacts/tests/tier1-dmm-e0878/receipt.json` (`sha256: 6b46623b05993e3536cd1bebb4c7fc7fd7eec2965e05195b29be837c92ccc005`)
- Upstream machine-readable receipts cross-verified:
  - `artifacts/tests/tier1-dmm-e0864/receipt.json` (`sha256: d23cf3d21b05b2cf2ee3e37c24c005b5d96c8d3020d82e3927d0cb8264d2b1ea` — verified via `E0878` builder)
  - `artifacts/tests/tier1-dmm-e0866/receipt.json` (`sha256` recorded in `receipt.json`)
  - `artifacts/tests/tier1-dmm-e0870/receipt.json` + `dmm_bodies_out.json` (592-unit Unicorn `dmm.ko` config/chain closure & live QEMU `/proc/udm/dmm_units`)
  - `artifacts/tests/tier1-dmm-e0871/receipt.json` (`av-cam.bin` `AllocNew` wrapper census & `D1A`/`D1B` decode)
  - `artifacts/tests/tier1-dmm-e0872/receipt.json` (`D1A` `idt-load-pa` vs header/directory boundary, `D2A` `dmm.ko` parser/quota decode, `nflasha15_unpacked` `.so` census)
  - `artifacts/tests/tier1-dmm-e0876/receipt.json` (exhaustive `av-cam.bin` & `nflasha15_unpacked` unit-consumer & static table census)
- Earlier foundational records: `E0035`, `E0047`, `E0146`, `E0148`, `E0795:ilce-7m3`, `E0796`, `E0847`, `E0849`, `E0852`, `E9006`

---

## 1. Consolidated Contract Verification (`252` items `DECOMPILED -> SPEC_READY`)

1. **Non-`D2B` contracts (`30/30` `DECOMPILED -> SPEC_READY`):**
   - `D1A` (`1/3` `SPEC_READY`, `2` kept `LOCATED`): `idt-load-pa` (`PA 0x20152000`, `0x63b4114c -> 0x635dd754(0xfa0074) -> 0x635dd834 -> 0x63b41184`). `idt-header-words` and `idt-section-directory` remain honestly `LOCATED` (zero consumer reads of `+0x18`, `+0x1c`, or `0x2b080` in `av-cam.bin` / `nflasha3_unpacked`, `E0849`/`E0872`).
   - `D1B` (`3/3` `SPEC_READY`): `rcraw-page` (`0xF3030000`), `rcraw-idt-register` (`0xF30317C4` read-back/write sites), `vph-ch51-buffers` (`0x14E90000`, `0x14FBC000`, `0x12C000` under root `0x0005`).
   - `D1C` (`1/1` `SPEC_READY`): `idt-init-vs-dfe` (independent prerequisites verified by `E0795:ilce-7m3` run36 vs run37).
   - `D2A` (`20/20` `SPEC_READY`): root/parent/OSD/VPH extents, 4-body `dmm.ko` Unicorn parse matrices (`ILCE-6400 2.00`, `ZV-1 2.01`, `ZV-E10 2.03`, `ILCE-7M3 4.04`), parent links, closures, `ZV-1` config cycle, and `0xE0B00` per-body shapes backed by `dmm.ko` disassembly (`dmm_ext_tbl_Init` `0xb8cc`, `InitExtra` `0xbc60`, `dmm_unit_tbl_Init` `0x9dc4`, `0xa658`).
   - `D2C` (`4/4` `SPEC_READY`): `handle-0x280` (`0x0417`), `handle-0x274` (`0x08cd`), `handle-0x276` (`0x08d0`), `handle-0x4092e` (`0x041C`/`0x0420`) backed by `dmm_unit_ctrl_MakeHandle` (`0x94c8`) & `dmm_unit_ctrl_Open` (`0x88e8`).
   - `D9R` (`1/1` `SPEC_READY`): `avcam-allocnew-0xe0b00-negative` (`E0847`/`E0871` exhaustive `AllocNew` + wrapper `0x63940be4` census).

2. **`D2B` consumer-verified unit contracts (`222/592` `SPEC_READY`, `370` kept `LOCATED`):**
   - Every one of the `222` `DECOMPILED` `D2B` units in `D2B_dmm_opengate_budgets.json` is cross-verified in `receipt.json` against both:
     - **(a) Config/extent/rule-mask contract:** Unicorn-executed `dmm.ko` `DmmConfig.bin` extent closure (`E0870` `dmm_bodies_out.json`, `E0847`, `E0872`) giving exact extent chains, owning root, Rule-0/Rule-5 eligibility, and rule-set size; and
     - **(b) Consumer/runtime observation:** exact binary consumer VA/table provenance (`av-cam.bin` wrappers/switch/tables, `libmprctrl.so`, `libObj.so`, `nflasha15_unpacked` `.so`s in `E0871`, `E0872`, `E0876`) or live QEMU `/proc/udm/dmm_units` / physical camera observation (`E0866`, `E0870`, `E0146`, `E0148`, `E9006`, `E0047`).
   - The `370` unattributed `D2B` units without static consumers or runtime observations remain `LOCATED`.

---

## 2. Shard Maturity Summary (Before -> After)

| Shard | Items | Before (`LOC`/`DEC`/`SPEC`, Maturity) | After (`LOC`/`DEC`/`SPEC`, Maturity) |
| --- | ---: | --- | --- |
| `D1A` | 3 | `2 / 1 / 0` (`36.67%`) | `2 / 0 / 1` (`50.00%`) |
| `D1B` | 3 | `0 / 3 / 0` (`60.00%`) | `0 / 0 / 3` (`100.00%`) |
| `D1C` | 1 | `0 / 1 / 0` (`60.00%`) | `0 / 0 / 1` (`100.00%`) |
| `D2A` | 20 | `0 / 20 / 0` (`60.00%`) | `0 / 0 / 20` (`100.00%`) |
| `D2B` | 592 | `370 / 222 / 0` (`38.12%`) | `370 / 0 / 222` (`53.12%`) |
| `D2C` | 4 | `0 / 4 / 0` (`60.00%`) | `0 / 0 / 4` (`100.00%`) |
| `D9R` | 1 | `0 / 1 / 0` (`60.00%`) | `0 / 0 / 1` (`100.00%`) |
| **ALL** | **624** | **`372 / 252 / 0` (`39.13%`)** | **`372 / 0 / 252` (`55.29%`)** |
