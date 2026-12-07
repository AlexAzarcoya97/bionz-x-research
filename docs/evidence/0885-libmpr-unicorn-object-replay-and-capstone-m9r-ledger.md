# E0885: `libmpr.so` Unicorn object-buffer concrete replay and Capstone `M9R` ledger (`MPR39+`)

**Date:** 2026-12-07
**Target:** `libmpr.so` (`ILCE-6400` FW 2.00 updater, SHA-256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`) + `DT_NEEDED` closure (`linked_set_sha256`: `cd3000234aeb8f8b2b6e782d3993cb91f3fbde75d897023cb47b26bceb8797d7`, `run_linked_set_sha256`: `ac5c0ea1f1bb1764bb265ccda3a3e76f95a39f0d47a73f188d671c7383414a71`)
**Tool:** `tools/research/libmpr_object_replay.py`
**Receipt:** `artifacts/tests/tier1-libmpr-e0885/receipt.json` (SHA-256 `1e86ce3a326e5531f7ca6155ed2778f66a2ba9f585330f19064af8d66270fa21`)

## 1. Scope and Guardrails

- Selects the exact **27,141** remaining `UNMAPPED` `M9R` internal `.ARM.exidx` function rows of `libmpr.so` (disjoint from `E2745` 877 rows, `E2751` 6,099 rows, `E2753` 462 rows, and all 3,020 named exports).
- Leaves `docs/libmpr-map/linked-internal-index.json`, `linked-internal-M9R-01.jsonl`, `linked-internal-M9R-02.jsonl`, `linked-internal-tail.jsonl`, `LINKED_INTERNAL_INDEX_SHA256`, and `TAIL_WITNESS_SHA256` untouched.
- Zero synthesized returns for `libmpr.so` code.

## 2. Pass 1 & Pass 2 Results (`M9R` Functions)

1. **Pass 1 (Unicorn object-buffer concrete replay -> `DECOMPILED` `0.60`):**
   - Each of the 27,141 rows ran in a fresh-state Unicorn ARM/Thumb engine mapped from `LinkedImage` at `RUN_BASE = 0x02000000`, resetting dirty writable `.data`/`.bss` pages cleanly between runs.
   - Provided 4 constructed RW object-buffer profiles (`args-zero`, `this-obj-zero`, `obj-zero`, `obj-self` with `r0..r3 -> 0x08000000..0x08030000` and scratch `0x08040000`), ARM `TPIDRURO = 0x08068000`, and Linux ARM `__kuser_memory_barrier` / `__kuser_cmpxchg` / `__kuser_get_tls` at `0xFFFF0FA0..0xFFFF0FE0`.
   - **5,647** rows returned cleanly to `SENTINEL` with `SP` and `r4-r11` preserved on `>= 2` profiles -> graded **`D` (`DECOMPILED`)**.
2. **Pass 2 (Capstone `.ARM.exidx` static disassembly -> `LOCATED` `0.25`):**
   - The remaining **21,494** rows were disassembled over their `.ARM.exidx` extent (`va..next_va`) in Capstone (Thumb-2, fallback ARM), recording exact byte size, decoded instruction count, `BL`/PLT callees, return/branch status (`ret`: 23,729, `tail`: 3,110, `partial`: 296, `noreturn`: 6 across all 27,141 rows; mode `T`: 27,141), and truncated `body_sha256` -> graded **`L` (`LOCATED`)**.

### SHA-256-Pinned Ledger

- Index: `docs/libmpr-map/linked-internal-object-index.json` (SHA-256 `c03e758ff83c0adbb552e6ca77d5b4dcc3d8d76125fc06cec8dfa33760034421`)
- Parts (each `< 1.5 MiB`):
  - `linked-internal-object-01.jsonl`: 10,346 rows, 1,399,954 B (`5c5d6c6d387a161f53eea8d647c568016a40205209b2582c539aaa7642762f8f`)
  - `linked-internal-object-02.jsonl`: 10,899 rows, 1,399,971 B (`7bbc9bfb296056fa0fb576b0db86e42c051fb6bbdf8c03034586a209b1a19df8`)
  - `linked-internal-object-03.jsonl`: 5,896 rows, 674,518 B (`49bb8a36a9fbe03dff86e2d4f1968b2f6f4a868008fa2ff22dda1e15bcf92024`)

## 3. Remaining `[TAG]` Verification (`E0882` -> `SPEC_READY`)

- Verified all **6** `DECOMPILED` Thumb-1 `LDR` `[TAG]`s (`E0882:thumb-ldr@0x...`) by decoding the `LDR rX, [pc, #imm]` literal pool pointer and confirming the exact `[TAG]` string in `.rodata` -> promoted to `SPEC_READY` (`E0885`).
- Verified all **102** `LOCATED` `.rel.dyn` `[TAG]`s (`E0882:rel-relative`) by resolving `R_ARM_RELATIVE` `r_offset` slots in `.rel.dyn` to their target string VAs and recording slot sections/containing `.ARM.exidx` functions in `receipt.json` (`100` in `M9R`, `1` in `M2E` `chp`, `1` in `M2F` `PLAY`) -> promoted to `SPEC_READY` (`E0885`).

## 4. Dashboard Maturity & Verification

- Overall `#libmpr` maturity: **77.15 % -> 85.33 %** (`85.3263 %`):
  - `abi`: 100.00 % (12 `SPEC_READY`)
  - `exports`: 100.00 % (3,020 `SPEC_READY`)
  - `tags`: 100.00 % (998 `SPEC_READY`)
  - `functions`: 50.36 % (`10,435 SPEC_READY`, `5,647 DECOMPILED`, `21,494 LOCATED`, `0 UNMAPPED`)
  - `imports`: 100.00 % (586 `SPEC_READY`)
- `M9R_residue.json` functions: `total: 34,848`, `unmapped: 0`, `located: 21,494`, `decompiled: 5,647`, `spec_ready: 7,707`.
- Verified with `libmpr_dashboard --check --out docs/libmpr-map`, `render_libmpr_status --check`, `knowledge_map build && knowledge_map check`, and `unittest` across `test_libmpr_phase0`, `test_libmpr_tail_witnesses`, `test_elf_linked_internal`, `test_libmpr_object_replay`, `test_elf_leaf_specs`, and `test_elf_linked_specs`.
