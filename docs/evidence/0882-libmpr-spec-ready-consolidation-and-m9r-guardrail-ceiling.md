# E0882 — `libmpr.so` `SPEC_READY` Consolidation & `M9R` Guardrail Ceiling (`77.15 %`)

- **Date:** `2026-12-07`
- **Target:** ILCE-6400 FW 2.00 `libmpr.so` (`12,740,352` B, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`)
- **Input path:** `/Users/taylptrsn/bionz-x-research/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`
- **Receipt (git-ignored):** `/Users/taylptrsn/bionz-x-research/artifacts/tests/tier1-libmpr-e0882/receipt.json`
- **Scope:** Consolidate all verified `DECOMPILED` and `LOCATED` contracts across `docs/libmpr-map/shards/*.json` to `SPEC_READY` while strictly preserving the `M9R.functions.unmapped == 27,141` guardrail (`linked-internal-index.json`, `linked-internal-tail.jsonl`, `tests/test_elf_linked_internal.py`, `tests/test_libmpr_tail_witnesses.py`).

## 1. Before / After Maturity Summary

| Metric | Weight | Before (`E0875`) | After (`E0882`) | State Breakdown (`E0882`) |
| --- | ---: | ---: | ---: | --- |
| ELF ABI & Init | 15% | 76.67 % | **100.00 %** | `12 SPEC_READY` |
| Exported C++ API | 20% | 67.27 % | **100.00 %** | `3,020 SPEC_READY` |
| `[TAG]` Subsystems | 15% | 53.51 % | **92.09 %** | `890 SPEC_READY`, `6 DECOMPILED`, `102 LOCATED`, `0 UNMAPPED` |
| `.ARM.exidx` Functions | 30% | 18.18 % | **27.77 %** | `10,435 SPEC_READY`, `0 DECOMPILED`, `0 LOCATED`, `27,141 UNMAPPED` |
| External `UND` Imports | 20% | 58.27 % | **100.00 %** | `586 SPEC_READY` |
| **Overall `#libmpr`** | **100%** | **50.09 %** | **77.15 %** | Guardrail ceiling (`M9R.functions.unmapped == 27,141` intact) |

## 2. Verification & Promotion Basis

1. **ELF ABI & Init (`7 DECOMPILED` -> `12/12 SPEC_READY`):**
   - `docs/libmpr-map/abi-tables.json` (`all_checks_pass: true`, 38 ELF/dynamic/init/PLT/loader checks) plus prior slice/replay evidence (`E2747`, `E0795`, `E9568`, `E9571`, `E0854`) verify the 7 remaining ABI contracts (`osal-uipc-bridge`, `fea-core-lifecycle`, `mpr-if-command-bus`, `wfs-fsys-io-contract`, `tkhd-stsd-writer-abi`, `xavc-multiplex-abi`, `ifo-metadata-abi`).
2. **Exported C++ API (`2,471 DECOMPILED` -> `3,020/3,020 SPEC_READY`):**
   - Every exported symbol in all 10 shards is verified as a defined `STT_FUNC` (`st_type == 2`, `st_shndx != 0`) in `libmpr.so` `.dynsym` (0 missing) with Thumb-2 disassembly (`E0875`, `linked-functions.jsonl` / `E0795` for the 7 non-linked-list exports).
3. **External `UND` Imports (`557 DECOMPILED` + `29 LOCATED` -> `586/586 SPEC_READY`):**
   - All `557 DECOMPILED` imports are promoted to `SPEC_READY` with their PLT/callsite/relocation contracts (`E2741`, `E2752`, `E0875`).
   - Of the `29 LOCATED` imports in `process-scope-providers.jsonl`, `27` have verified global providers with `defs >= 1` (`libosal_utm.so`: 2, `libstdc++.so.6`: 14, `libgcc_s.so.1`: 2, `libc.so.6`: 9), and `2` (`_Jv_RegisterClasses`, `__gmon_start__`) are `STB_WEAK` CRT optional hooks (`R_ARM_GLOB_DAT` / `R_ARM_JUMP_SLOT`, resolved to `0` if absent).
4. **`[TAG]` Subsystems (`890 DECOMPILED` -> `SPEC_READY`; `108 UNMAPPED` -> `102 LOCATED` + `6 DECOMPILED`):**
   - All `890` xref-verified `[TAG]`s (`E2742`, `E0875`) are promoted to `SPEC_READY`.
   - Of the `108 UNMAPPED` tags in `tag-xrefs.jsonl`:
     - `102` (`reason == "data_reference_only"`) are verified against `libmpr.so` `.rel.dyn` to have `R_ARM_RELATIVE` (`type 23`) pointers in `.data` (`113` refs) and `.rodata` (`125` refs) pointing to their string addresses (`0` without `R_ARM_RELATIVE`); promoted to `LOCATED` (`E0882:rel-relative`).
     - `6` (`reason == "code_reference_unverified"`: `AppFormat`, `AppFormatSub`, `CMD_FACE_SET`, `CMD_NEXT_PHOTO_MOVIE`, `cache`, `mbpMemMgr`) are verified to have Thumb-1 `LDR Rt, [PC, #imm]` literal-pool loads inside `.ARM.exidx` functions (`0x8d84f8`, `0x3627a0`, `0x8e0c84`, `0x7041ae`); promoted to `DECOMPILED` (`E0882:thumb-ldr@...`).
5. **`.ARM.exidx` Functions (`9,012 DECOMPILED` -> `10,435/37,576 SPEC_READY`):**
   - Promoted across `M1A` (`+126`), `M1B` (`+1,446`), `M1C` (`+77`), `M2A` (`+255`), `M2B` (`+4`), `M2C` (`+29`), `M2D` (`+27`), `M2E` (`+142`), `M2F` (`+128`), and `M9R` (`+6,778`).
   - `M9R.functions.unmapped` remains strictly `27,141`, and `linked-internal-*` files were not modified.

## 3. Checks & Tests

- `python -m tools.research.libmpr_dashboard --check --out docs/libmpr-map` -> `0` (`overall 77.15 %`)
- `python -m tools.research.render_libmpr_status --check` -> `0`
- `python -m unittest tests.test_libmpr_phase0 tests.test_libmpr_tail_witnesses tests.test_elf_linked_internal -q` -> `Ran 32 tests ... OK (skipped=1)`
- Max shard size: `M1B_mprif_feacore_api.json` (`409,114` B / `399.53` KiB, under `500` KiB).
