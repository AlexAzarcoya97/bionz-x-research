# E0876: Exhaustive `av-cam.bin` & `nflasha15_unpacked` DMM Unit-Consumer and Static Table Census (`D2B`: `222/592 DECOMPILED`, `39.13%`)

**Date:** 2026-12-07
**Area:** `dmm-idt` (`U-07`–`U-12`, `F03`)
**Inputs / Receipts:**
- `ILCE-6400` 2.00 `av-cam.bin` (`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, `ORIL` base `0x635c6000`)
- `ILCE-6400` 2.00 `setting/DmmConfig.bin` (`3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd`, 592 unit rows)
- `ILCE-6400` 2.00 `nflasha15_unpacked/{lib/*.so, bin/*, sbin/*, kmod/*.ko}` (19 `.so`s and 11 `.ko`s carrying `0x0061003c`, plus PLT/exported DMM wrappers)
- Receipt: `artifacts/tests/tier1-dmm-e0876/receipt.json` (`sha256: ee12ebc376490307e7df924979e54fa0df84045bbfaf0500852e0b804f1b7441`)

---

## 1. Exhaustive `av-cam.bin` DMM Wrapper, Switch, and Table Census (`+65 D2B` units)

1. **Multi-layer DMM wrappers & IT-block constant propagation (`+45` `LOCATED -> DECOMPILED`):**
   - Tracing all callers of `0x635dd770` (the single DMM UIPC send helper, 8 callers all in `0x63940284..0x63941344`) and their 1-hop/2-hop wrappers (`0x63940284`, `0x63940be4`, `0x6394040c`, `0x63940c50`, `0x63940dc8`, `0x63d3681a`, `0x638e7830` with 71 callers, `0x638e67a4` with 41 callers, `0x63d3687c`, `0x63940598`, `0x63d36734`, `0x63ac570c`) with full Thumb-2 `ldr [pc, #imm]`, `movw`/`movt`, `orr`, and `it`/`ite` conditional evaluation across 159 caller functions resolves **86** distinct D2B units (**45** newly promoted `LOCATED -> DECOMPILED`, including `0x20500`, `0x20600`, `0x25416`, `0x30700`, `0x32217`, `0x50505`, `0x5056e`, `0x50b0b`, `0x50b0c`, `0x50b2e`, `0xe1800`, `0x170417`, `0x170571`, `0x173617`, `0x20221d`, `0x80020500`, `0x80024a67`, `0x80170572`, `0x80203264`).
2. **`unit_type` switch dispatch (`+4` `LOCATED -> DECOMPILED`):**
   - `0x638b6f92` explicitly switches on `r0` (`unit_type`) across `0x125`, `0x229`, `0x254`, `0x2b3`, `0x3a8`, `0x50504`, `0x50505`, `0x5056e` (`4` newly promoted).
3. **Verified `.data`/`.rodata` descriptor tables (`+16` `LOCATED -> DECOMPILED`):**
   - `0x63ddf410..0x63ddf608` (24-byte descriptors, `unit_type` at `+0x14`: `0x299`, `0x50b3f`, `0x240b2e`)
   - `0x63ddf60c..0x63ddf6bc` (20-byte descriptors, `unit_type` at `+0x08`/`+0x0c`: `0x60b3b`, `0x60b3c`, `0x6190d`, `0x6190e`, `0x6190f`, `0x6193f`, `0x61940`)
   - `0x63e419fc..0x63e41a24` (11-element `uint32_t` unit array: `0x20f..0x216`, `0x50504`, `0x50505`, `0x5056e`)
   - `0x64525f80..0x64527260` (56-byte `0x38` descriptors, `unit_type` at `+0x18`: `0x6190d`, `0x13250d`, `0x13253c`, `0x13260d`, `0x13290e`)
   - `0x63e2e88c..0x63e2e8d4` (12-byte `(unit_type, sub_idx, byte_size)` table: `0x3b7`, `0x3b8`, `0x50b3f`)

---

## 2. Exhaustive `nflasha15_unpacked` User-Space & `kmod` Census (`+60 D2B` units)

1. **`libmprctrl.so` `DmmAccess::UnitTypeTableSelect` (`+53` `LOCATED -> DECOMPILED`):**
   - `_ZN9DmmAccess19UnitTypeTableSelectEi` (`0x01f74c`) switches on `mode_id` (`0..0x2c`) into `t_unitTypeConvertList` tables in `.data[0x45da4..0x46a20]` (12-byte `(unit_type, area_id, flag)` entries terminated by `0xffff0000`), resolving **53** additional `LOCATED` D2B units (`0x80f1a..0x8125b`, `0x30000003`, `0x30000004`, `0x30000007`, etc.).
2. **User-space PLT/internal DMM callers (`+4` `LOCATED -> DECOMPILED`):**
   - `libInfraFsys.so` (`mcmn_dmm_alloc` -> `0x15b`), `libInfraMscServer.so` (`UsbSyncAllocPhysBuffer` -> `0x190800`), `libObj.so@0x118140` (`DmmCh::allocNew` `ite ne` -> `0x50b3f`), and `libInfraCacheMgr.so@0x14b08`/`0x14b0e` (`Canvas::GetCanvasInfo`/`CreateCanvas` -> `0x82d0c`, `0x82d7e`).
3. **`libObj.so` static descriptor tables (`+3` `LOCATED -> DECOMPILED`):**
   - `.data[0x13821a0..]` (48-byte `0x30` entries, `unit_type` at `+0x1c`: `0x40a2e`, `0x8004092e`) and `.rodata[0xe42148..0xe42150]` (`0x220b2e`, `0x50b3f`).

---

## 3. Static-Consumer Ceiling & `DmmConfig.bin` Check

- `DmmConfig.bin` (`77,108` B) contains only extent headers, `(unit_type, extent_id_list)` rows, and the 44-byte build tag (`for ilc8g-astra 2019/02/18 09:50:12`), with no owner/group strings.
- Across all `av-cam.bin` DMM wrappers/tables and all `nflasha15_unpacked` `.so`/`bin`/`sbin`/`kmod` binaries, **125** `LOCATED` D2B units are newly promoted (`97 -> 222 DECOMPILED`, `495 -> 370 LOCATED`, `0 UNMAPPED`), lifting overall `#dmm-ko`/`#idtdmm` maturity from **`32.12%` (`127/624`)** to **`39.13%` (`252/624`)**.
- **Observed ceiling:** The remaining **370 `LOCATED` D2B units** have no static `unit_type` consumer or table reference in `av-cam.bin` or `nflasha15_unpacked` (e.g., dynamically computed `unit_type`s with mode/share bits, cross-body/unused `DmmConfig.bin` entries, or Sabin/sub-micro consumers).
