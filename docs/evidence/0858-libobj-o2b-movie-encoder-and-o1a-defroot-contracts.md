# E0858 — libObj.so: O2B (`InfMovieEncoder`/`MprAcsr`) and O1A (`DefRootView`/boot/OSAL) static Capstone Thumb-2 disassembly audit

2026-12-07. Offline static ELF and Capstone Thumb-2/ARM disassembly audit of the ILCE-6400 firmware 2.00 updater `libObj.so`. No camera, USB, emulator, or network access.

This record audits all remaining `LOCATED` tags and imports in domain shards `O2B` (`InfMovieEncoder`, `MprAcsr`, 431 imports) and `O1A` (10 boot/power/OSAL tags, 95 imports) and promotes them to `DECOMPILED` for their static ELF/PLT/caller-side call-site contracts. Per project rules, static disassembly never raises an item above `DECOMPILED` (`SPEC_READY` requires replayable execution).

## Inputs & Outputs

| Artifact | Size | SHA-256 / Notes |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| `docs/libobj-map/plt-slot-providers.jsonl` (E8518) | 542,359 | 2,547 `.rel.plt` slot provider rows |
| `docs/libobj-map/tag-xrefs.jsonl` (E2742) | 1,976,207 | `.rodata` `[TAG]` xref ledger |
| `artifacts/tests/libobj-o2b-o1a-2026-12-07/receipt.json` | 618,530 | Machine-readable Capstone audit receipt |

## Method

1. **PLT/GOT stub decoding:** Decoded all `2,547 / 2,547` `.rel.plt` `R_ARM_JUMP_SLOT` entries in `.plt` (`0x000fcb3c`, size `32,200` B) by matching the 12-byte ARM sequence (`add ip, pc, #imm`; `add ip, ip, #imm`; `ldr pc, [ip, #imm]!`) and resolving rotated ARM immediates to their GOT `r_offset`. Identified `404` stubs preceded by a 4-byte Thumb `bx pc; nop` (`0x4778 0x46c0`) veneer at `arm_stub - 4`.
2. **`.text` call-site scan:** Scanned all 32-bit Thumb-2 `bl`, `blx`, and `b.w` instructions in `.text` targeting either the ARM PLT stub or its Thumb veneer, mapping each call site to its `.ARM.exidx` unwind interval and disassembling a Thumb-2 window around sample call sites with Capstone.
3. **`.rel.dyn`-only imports:** Verified the `3` target imports absent from `.rel.plt` (`1` in `O1A`, `2` in `O2B`) against `.rel.dyn`.
4. **`[TAG]` code-reference disassembly:** Disassembled containing `.ARM.exidx` functions for all `10` `O1A` `LOCATED` tags (from `tag-xrefs.jsonl`) and the `2` `O2B` `LOCATED` tags (`InfMovieEncoder`, `MprAcsr`, via Thumb `ldr rX, [pc, #imm]` + `add rX, pc` literal-pool resolution into `.rodata`).

## O2B Findings (`InfMovieEncoder`, `MprAcsr`, and 431 imports)

### O2B Tags (2 `LOCATED` -> `DECOMPILED`)

| Tag | Occurrences | Code refs | Sample `.ARM.exidx` function | Sample site & `.rodata` string |
| --- | ---: | ---: | --- | --- |
| `InfMovieEncoder` | 413 | 460 | `0x002785b4..0x00278620`, `0x00278764..0x002791d0` | `0x002785dc`: `"[InfMovieEncoder]InfraMovieEncoderSeqEncStart2Astra Destroy. "`; `0x00278782`: `"[InfMovieEncoder]InfraMovieEncoderSeqEncStart2Astra. %p, cid = 0x%x. prmAddr = 0x%x. logicAddr = 0x%x"` |
| `MprAcsr` | 244 | 280 | `0x008aa088..0x008aa0d0`, `0x0097a7e8..0x0097b900` | `0x008aa0a6`: `"[0x%04x][MprAcsr] "`; `0x0097a806`: `"[MprAcsr] CallbackPoint : "` |

### O2B Imports (431 `LOCATED` -> `DECOMPILED`)

- **429 / 431** imports map 1-to-1 to decoded `.rel.plt` stubs and have **983** direct Thumb-2 `bl`/`blx`/`b.w` call sites in `.text` (e.g., `_ZN5MprIf10CancelCopyEv` -> PLT `0x000fdd20`, 1 call site; `_ZN35C_DataflowInfra_Entry_ImageSizeInfo18SetData_YcCompressEh` -> PLT `0x000fe830`, 8 call sites; `_ZN3MWF9ParamDump4dumpEPNS_5ParamE` -> PLT `0x001041dc`, 7 call sites).
- **2 / 431** imports are `.rel.dyn` `R_ARM_GLOB_DAT` (`r_info_type = 21`) `STT_OBJECT` global pointers rather than PLT functions:
  - `_ZN7MprCtrl8mp_mprIfE` at GOT `0x0136d72c`
  - `_ZN7MprCtrl16mp_eventSwitcherE` at GOT `0x01372948`
- **Provider breakdown (431 imports):** `libmpr.so` (359), `libmprctrl.so` (66), `libMWF.so` (2), `dataflowInfraFramework.so` (1), `libBizFw2.so` (1), `.rel.dyn` `STT_OBJECT` (2).

## O1A Findings (10 boot/power/OSAL tags and 95 imports)

### O1A Tags (10 `LOCATED` -> `DECOMPILED`)

| Tag | Occurrences | Code refs | Sample `.ARM.exidx` function | Sample site & `.rodata` string |
| --- | ---: | ---: | --- | --- |
| `CmdToSalStatInfra` | 1 | 1 | `0x00981998..0x00981cb8` | `0x009819a8`: `" [CmdToSalStatInfra] Call"` |
| `M_BOOT` | 3 | 3 | `0x00422b24..0x00422bd0` | `0x00422b40`: `"[M_BOOT] onGetInfo() m_getEnable==false"` |
| `M_BOOTEE` | 39 | 40 | `0x00422d3c..0x00422e48` | `0x00422d4c`: `"[M_BOOTEE] testShowInformation() in"` |
| `M_POWER` | 200 | 188 | `0x0066f150..0x0066f3c4`, `0x0066f434..0x0066f5a0` | `0x0066f370`: `"[M_POWER] setCautionFactorBoxTempHighCountdown() :0x%X"`; `0x0066f47a`: `"[M_POWER] chkErrorCode() a_err:OSAL_ERR_PAR"` |
| `M_USB_POWER` | 4 | 4 | `0x0071e1b0..0x0071e2d0`, `0x0071e474..0x0071e534` | `0x0071e1ba`: `"[M_USB_POWER]ActionBusPowerSupplyStateChanged"`; `0x0071e480`: `"[M_USB_POWER]ActionBusPowerStartCmp"` |
| `PARAMID_BOOT_KEY` | 1 | 1 | `0x006b1808..0x006b19c4` | `0x006b1894`: `"[M_ROOT] testGetBootInfo() l_pNumber NULL[PARAMID_BOOT_KEY]"` |
| `PARAMID_BOOT_STATE` | 1 | 1 | `0x006b1808..0x006b19c4` | `0x006b1954`: `"[M_ROOT] testGetBootInfo() l_pNumber NULL[PARAMID_BOOT_STATE]"` |
| `PARAMID_BOOT_TYPE` | 1 | 1 | `0x006b1808..0x006b19c4` | `0x006b18f4`: `"[M_ROOT] testGetBootInfo() l_pNumber NULL[PARAMID_BOOT_TYPE]"` |
| `PARAMID_POWER_TYPE` | 1 | 1 | `0x00670068..0x00670224` | `0x006700c4`: `"[M_POWER] testGetPowerStatus() l_pNumber NULL[PARAMID_POWER_TYPE]"` |
| `WRPPR_UIPC` | 8 | 6 | `0x00660fd4..0x0066102c`, `0x0066102c..0x0066107c`, `0x0066107c..0x006610c4` | `0x00660fe2`: `"[WRPPR_UIPC] initialize in"`; `0x0066103a`: `"[WRPPR_UIPC] finalize in"`; `0x00661088`: `"[WRPPR_UIPC] toActivate in"` |

### O1A Imports (95 `LOCATED` -> `DECOMPILED`)

- **94 / 95** imports map 1-to-1 to decoded `.rel.plt` stubs and have **11,512** direct Thumb-2 `bl`/`blx`/`b.w` call sites in `.text` (e.g., `Fsys_GetFreeSpace` -> PLT `0x000fdeac`, 4 call sites; `_ZN11ObjAvbbcCmn10OsalSndMsgEjPKhj` -> PLT `0x000feec0`, 216 call sites).
- **1 / 95** import is a `.rel.dyn` `R_ARM_ABS32` (`r_info_type = 2`) vtable slot entry rather than a direct PLT call:
  - `_ZN5AVBIZ8UNIVERSE13UActiveObject25SendMsgToAppFromAppThreadEPN3MWF6ObjMsgE` at `.data.rel.ro` `0x013235a8` and `0x013380e0`.
- **Provider breakdown (95 imports):** `libc.so.6` (28), `libpthread.so.0` (19), `libosal_uipc.so` (15), `libmprctrl.so` (11), `libBizFw.so` (7), `libosal_utm.so` (6), `libInfraMediaCommon.so` (3), `libInfraFsys.so` (1), `libMWF.so` (1), `libUsbControl.so` (1), `libBizFw2.so` (1), `libdl.so.2` (1), `.rel.dyn` vtable slot (1).

## Boundaries & Shard Promotions

- All `22` `O1A` functions/exports and `14` `O2B` functions/exports were already `DECOMPILED` (`E2749`, `E8519`, `E0795:O2B:entry`, `E8530`).
- Promoted in `docs/libobj-map/shards/O1A_elf_abi_defroot.json`: `10` tags (`LOCATED` -> `DECOMPILED`) and `95` imports (`LOCATED` -> `DECOMPILED`), citing `E0858`.
- Promoted in `docs/libobj-map/shards/O2B_movie_encoder_mpracsr.json`: `2` tags (`LOCATED` -> `DECOMPILED`) and `431` imports (`LOCATED` -> `DECOMPILED`), citing `E0858`.
- External provider runtime behavior (`libmpr.so`, `libosal_uipc.so`, `libmprctrl.so`, etc.) and live camera execution remain out of scope; all promoted items stay at `DECOMPILED`.
