# E0872: `D1A` `av-cam.bin` `[IDT]` Consumer Decode, `D2A` `dmm.ko` Table Parsers, and `D2B` Multi-Consumer Unit Census

**Date:** 2026-12-07
**Area:** `dmm-idt` (`U-07`–`U-12`, `F03`)
**Inputs / Receipts:**
- `ILCE-6400` 2.00 `av-cam.bin` (`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, `ORIL` base `0x635c6000`)
- `ILCE-6400` 2.00 `kmod/dmm.ko` (`c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f`, `.text` at file `+0x34`)
- 19 `ILCE-6400` 2.00 user-space `.so` libraries under `nflasha15_unpacked/lib/` containing OSAL queue `0x0061003c`
- Receipt: `artifacts/tests/tier1-dmm-e0872/receipt.json` (`sha256: fbeab50715f0afede27abf20a64b9389f81b291776c587fc692bda62188861c3`)

---

## 1. `D1A` `av-cam.bin` `[IDT]` Consumer & Negative Directory Check (`1/3 DECOMPILED`, `2 LOCATED`)

Thumb-2 Capstone disassembly of `ILCE-6400` `av-cam.bin` (`0x635dd834`, `0x63b40b54..0x63b41624`) establishes the exact `idt_cam.bin` consumer behavior and corrects `E0871`'s reading of `0x63b41270`:
- **`0x635dd834` is `pa_to_va(pa)`**, an OSAL vtable trampoline (`[r3+0x14] -> [+0x304]`, 58 `BL` callers across `av-cam.bin`), not an IDT parser.
- **`0x63b4114c`** (1 caller: `0x63b411a0`) fetches the `idt_cam.bin` PA via `0x635dd754(0x00fa0074)` (Backup/SysParam item `0x00fa0074`, `0x20152000`).
- **`0x63b41158(pa)`** (1 caller: `0x63b411a6`) calls `0x635dd834(pa)` -> `va`, stores `word[0]` (`0xB03B003D`) to GOT slot `0x8864`, and checks `word[0] & 0xffff == 0x003d` (`ldrh r0, [r0]; uxth r0, r0; sub.w r3, r0, #0x3d`).
- **`0x63b41184` (`IDT_Init`)** calls `0x63b4114c` and `0x63b41158`, stores the `0x003d` check result in GOT slot `0x4c44`, and on `r0 != 1` logs `"[IDT]: IDT : Init NG : address = %x"` (`0x63f774d8`) and faults (`0x63d404a4(6, 0, 7)`).
- **`0x63b412ac`** is the `[IDT]` TOP state machine: **`0x63b41270`** looks up `state_table[state * 4 + cmd]` (`0x63e3bfa0`) and **`0x63b41284`** dispatches `action_table[state * 4 + cmd]` (`0x64562c0c` -> `0x63b40ec1..0x63b410b9`), not an IDT header validator.
- **Negative finding:** Scanning `av-cam.bin` and all sibling binaries in `nflasha3_unpacked/` finds **0** literal references to `0x20152000`, `0x0002b080`, or `0x0002b190`, and **0** reads of `+0x18` or `+0x1c` on the `idt_cam.bin` VA in `0x63b40000..0x63b41600`. `idt_cam.bin`'s header words (`+0x20..+0x7C`) and 68-entry directory (`+0x2b080`) are consumed outside `av-cam.bin` (e.g., Sabin/DSP hardware or sub-micro firmware). Accordingly, `idt-header-words` and `idt-section-directory` remain `LOCATED` (`D1A`: `1/3 DECOMPILED`).

---

## 2. `D2A` `dmm.ko` Table Parsers & Parent/Rule-Quota Logic (`20/20 DECOMPILED`)

ARM32 Capstone disassembly of `ILCE-6400` 2.00 `dmm.ko` (`.text` at file `+0x34`) verifies all table-parsing and extent-selection invariants at instruction level:
- **`dmm_ext_tbl_Init` (`0xb8cc`):** Reads up to 3 80-byte (`0x50`) root headers (`[r5, #8]` `word[2]` `== 0xffffffff` terminates) and up to `0x400` (1024) extent headers into `0x14a740`, terminating on `word[2] == 0xffffffff` (`cmn r2, #1` at `0xb9cc`). Each header stores its leaf array pointer at `word[0]` (`[r5]`), parent ID at `word[2]` (`[r5, #8]`), and own extent ID at `word[3]` (`[r5, #0xc]`). For `id <= 0x400`, `ext_id_to_hdr_idx[id]` (`0x15f110 + 0x644 + id*2`) maps ID to header index (`0xb9dc..0xba04`). Each header is followed by 20-byte (`0x14`) leaf rows (`max 0x260` per header, `0xc00` total) terminated by `leaf.word[2] == 0xffffffff` (`0xba74..0xba7c`), with `leaf.word[4]` bitflags `0x40000000`, `0x80000000`, `0x04000000`, `0x08000000` (`0xbb0c..0xbc08`).
- **`dmm_ext_tbl_InitExtra` (`0xbc60`):** Reads an 80-byte header and checks `word[2] == 0xffffffff` (`0xbc88`), appends extra 80-byte headers whose `word[3]` ID lies in `0x3b6..0x3e7` (`0xbd04..0xbd10`), and registers `ext_id_to_hdr_idx[id]`.
- **`dmm_unit_tbl_Init` (`0x9dc4`):** Reads up to `0x400` (1024) 8-byte unit rows (`unit_type` at `word[0]`, extent-ID list pointer at `word[1]`) into `0x10d5c8` until `unit_type == 0xffffffff` (`0x9e08`), with each unit's `uint32_t` extent-ID list terminated by `0xffffffff` (`0x9e48..0x9e50`, max `0xc00` entries total in `0x10a5c8`).
- **`0xa658` (extent candidate walk & rule check):** Walks candidate linked list (`r5 = [r5, #0x44]`), verifying `extent_id == r7` (`[r5, #0x20]`), `rule_mask` (`[r5, #0x10]`), `size != 0` (`[r5, #0xc]`), unlocked (`[r5, #0x28] == 0`, `([r5, #2] & 1) == 0`), and for non-null header pointer `[r5, #0x1c]` (`sb = [r3, #0x30]`, `rule <= 0x3f`) reads `sl = *(uint8_t*)(hdr_base + 0x50*idx + rule + 0x10)` (`header[0x10 + rule]` at `0xa798`). Rejects if `sl == 0` (`0xa79c`), and otherwise requires `sl >= active_count(id)` (`0xa7b8..0xa7c0`), proving `header[0x10 + rule]` is both an activation flag and a per-extent concurrency quota.

All `16` remaining `LOCATED` items in `D2A_dmm_extent_map.json` (`dmm-parse-*`, `dmm-parents-*`, `dmm-closure-*`, `dmm-cycle-zv-1`, `dmm-e0b00-shape-*`) are promoted to `DECOMPILED`, bringing `D2A` to **`20/20 DECOMPILED` (`100.00%`)**.

---

## 3. `D2B` Multi-Consumer Unit Census (`97/592 DECOMPILED`, `+35`)

1. **`dmm.ko` boot & power-on handlers:**
   - `s_UnitInit` (`.rodata` `0xdb8`, 336 B) starts with `0xffffffff, 0xffffffff` (followed by zeros); `dmm_unit_ctrl_InitBootUnit` (`0x95f4`) scans `s_UnitInit` until `0xffffffff`, yielding **0** hardcoded boot units in `dmm.ko` on `ILCE-6400` 2.00.
   - `dmm_ctrl_PoweronUnitHdlr` (`0x5494`) reads `unit_type` dynamically from UIPC message offset `+0xe` (`ldrh r0, [r0, #0xe]`) and calls `dmm_unit_ctrl_SetPoweronUnit` (`0x9c80`).
2. **19 user-space `.so` libraries (`0x0061003c` UIPC queue):**
   - Decoded UIPC message builders (e.g. `libsencore.so` `_Z9dmm_allocmPt` `0x13258` with `cmd=0x192`, `timeout=0x2710`, `unit_type` at `[msg+0x14]`; `libObj.so` `ObjAvbbcCmn::OsalSndMsg` / `DmmAccess` / `DmmCh` PLT callers; `libInfraHdmi.so` `DataflowInfraSender::SendASync`; `libInfraDlnaControl.so` `DlnaControl::dmm_alloc_unit`; `libInfraMakeScenario.so` `DmmAccess::DmmAllocateAndOpen`; `libupdaterufp.so` `udtr_alloc_dmm`) resolve **31 distinct D2B units** across `libObj.so`, `libmpr.so`, `libInfraDlnaControl.so`, `libInfraMakeScenario.so`, and `libupdaterufp.so`.
3. **`av-cam.bin` secondary DMM APIs:**
   - Scanning `0x6394040c` (`cmd=0xc`), C++ wrapper `0x63940c50` (`38` callers, `r1 = unit_type`), `0x63940598` (`cmd=2`, `5` callers), and `0x63940dc8` (`AllocNewWait`, `9` callers, `r0 = unit_type`) resolves **10 distinct D2B units** (`0x001de`, `0x00204`, `0x0022e`, `0x00293`, `0x0032b`, `0x003e9`, `0x6190e`, `0x174f60`, `0x175616`, `0x20221c`).
4. **Combined D2B impact:**
   - Across both scans, **41 distinct D2B units** are statically resolved (**6** already `DECOMPILED` from `E0870`/`E0871`, **35** newly promoted `LOCATED -> DECOMPILED`).
   - `D2B_dmm_opengate_budgets.json` advances from `62 DECOMPILED, 530 LOCATED` to **`97 DECOMPILED, 495 LOCATED, 0 UNMAPPED`** (`592` total).
