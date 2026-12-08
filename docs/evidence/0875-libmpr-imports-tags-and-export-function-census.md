# E0875 - `libmpr.so` External `UND` Imports, `[TAG]` Xrefs, and Export/Function Census

Date: 2026-12-07. Offline static analysis of the ILCE-6400 firmware 2.00 `libmpr.so` (`0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`). No camera, USB, emulator, or network access.

## Inputs and tools

| Input / Artifact | Details | SHA-256 |
| --- | --- | --- |
| `nflasha15_unpacked/lib/libmpr.so` | `12,740,352` B, ELF32 ARM LE (`ET_DYN`, Thumb-2) | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `docs/libmpr-map/import-providers.json` (E2741) | `DT_NEEDED` provider mapping for `586` `UND` imports | `518f59894e5338133694f3b39d96db91e3e1bc284a8c7e8bdd5a3fff95ee3064` |
| `docs/libmpr-map/tag-xrefs.jsonl` (E2742) | `998` `[TAG]` strings and `.text` literal-pool `LDR` xrefs | tracked |
| Receipt `artifacts/tests/tier1-libmpr-e0875/receipt.json` | `1,980,160` B, full per-symbol/tag/export/function census | `f7faf8c6b235ca8777014670ee29f7dd20e978f3fde07e0fc78a02205edc5278` |

Tools: Python 3.14 (`/Users/taylptrsn/bionz-x-research/venv/bin/python`), Capstone (`CS_ARCH_ARM`, `CS_MODE_THUMB`), `/usr/bin/c++filt`.

## Summary of maturity progression (`#libmpr`: 30.91 % -> 50.09 %)

| Metric | Weight | Before | After | State breakdown (After) |
| --- | ---: | ---: | ---: | --- |
| ELF ABI & Init | 15% | 76.67 % | 76.67 % | `5 SPEC_READY`, `7 DECOMPILED` (`n=12`) |
| Exported C++ API | 20% | 42.43 % | **67.27 %** | `549 SPEC_READY`, `2,471 DECOMPILED`, `0 LOCATED` (`n=3,020`) |
| `[TAG]` Subsystems | 15% | 22.29 % | **53.51 %** | `890 DECOMPILED`, `0 LOCATED`, `108 UNMAPPED` (`n=998`) |
| `.ARM.exidx` Functions | 30% | 16.20 % | **18.18 %** | `1,423 SPEC_READY`, `9,012 DECOMPILED`, `0 LOCATED`, `27,141 UNMAPPED` (`n=37,576`) |
| External `UND` Imports | 20% | 13.59 % | **58.27 %** | `557 DECOMPILED`, `29 LOCATED`, `0 UNMAPPED` (`n=586`) |
| **Overall** | 100% | **30.91 %** | **50.09 %** | `docs/libmpr-map/libmpr_progress.json` |

## 1. External `UND` Imports (`586` symbols, `.plt` + `.rel.plt` + `.text` `BL`/`BLX`)

- Parsed `.dynsym` (`586` `SHN_UNDEF` `GLOBAL`/`WEAK` symbols), `.rel.plt` (`571` `R_ARM_JUMP_SLOT` entries), `.rel.dyn` (`R_ARM_GLOB_DAT`/`R_ARM_ABS32`/`R_ARM_COPY`), and `.plt` (`0x001919c4`, `sz=0x1b98`), matching all `571` ARM PLT stubs and preceding Thumb-to-ARM veneers (`bx pc; nop` = `0x4778 0x46c0`).
- Scanned `.text` (`0x00193560..0x0095dd74`) for all 32-bit Thumb-2 `BL`/`BLX` callsites targeting `.plt`: **`16,641` total callsites** across **`551` `UND` imports**.
- Demangled all `C++` symbols via `c++filt` and categorized all `586` imports:
  - `cpp_mangled_external`: `196`, `external_other`: `96`, `posix_glibc:libc.so.6`: `84`, `cpp_abi:libstdc++.so.6`: `60`, `sony_lib:libInfraFsys.so`: `54`, `posix_glibc:libclema.so`: `34`, `posix_glibc:libpthread.so.0`: `29`, `sony_osal_unlinked`: `14`, `cpp_abi:libgcc_s.so.1`: `11`, `sony_lib:libbackup.so`: `5`, `posix_glibc:libm.so.6`: `2`, `abi_runtime`: `1`.
- Top called `UND` imports:
  - `memcpy` (`libc.so.6`, PLT `0x00192410`): `2,472` calls across `1,474` caller functions
  - `_ZdlPv` (`libstdc++.so.6`, PLT `0x001923ac`): `1,962` calls across `1,623` caller functions
  - `_Znwj` (`libstdc++.so.6`, PLT `0x001924b8`): `1,810` calls across `695` caller functions
  - `memset` (`libc.so.6`, PLT `0x00192e10`): `1,438` calls across `999` caller functions
  - `__cxa_end_cleanup` (`libstdc++.so.6`, PLT `0x00192ea4`): `1,356` calls across `1,356` caller functions
  - `snprintf` (`libc.so.6`, PLT `0x00192be0`): `1,238` calls across `180` caller functions
  - `__aeabi_uidiv` (`libgcc_s.so.1`, PLT `0x001922fc`): `1,115` calls across `527` caller functions
  - `__aeabi_uidivmod` (`libgcc_s.so.1`, PLT `0x00193294`): `702` calls across `392` caller functions
- The remaining `35` `UND` imports have `0` direct `BL`/`BLX` callsites in `.text` (`20` with `.plt` stubs, `16` with `.rel.dyn` relocations); `6` already `DECOMPILED` in E0795/E2741 remain `DECOMPILED`, and `29` are `LOCATED` (`557 DECOMPILED`, `29 LOCATED`).

## 2. `[TAG]` Subsystems (`998` tags)

- All `890` `[TAG]` entries with verified `.text` PC-relative literal-pool `LDR` xrefs in `tag-xrefs.jsonl` (`876` from E2742 + `14` `prior_LOCATED` tags with `69` to `1,454` verified `code_ref_count`s) had their owning `.ARM.exidx`/export functions and nearby `BL`/`BLX` log/consumer callsites verified in Thumb-2 and were promoted `LOCATED -> DECOMPILED`.
- The `108` `UNMAPPED` tags (`102` `data_reference_only` + `6` `code_reference_unverified`) remain `UNMAPPED`.

## 3. Exported C++ API (`3,020` symbols) & `.ARM.exidx` Function Census (`37,576` regions)

- Demangled all `3,020` exported symbols via `c++filt` and disassembled `[vaddr, vaddr + size)` in Thumb-2 with Capstone:
  - `549 SPEC_READY`: `265` prior (E2743/E2749) + `171` pure leaf functions (`<= 12` Thumb-2 instructions, no `BL`/`BLX`, clean return within `st_size`) + `113` single-call wrapper/forwarder functions (`<= 12` Thumb-2 instructions, `1` `BL`/`BLX` call, clean return).
  - `2,471 DECOMPILED`: clean Thumb-2 body decode over `[vaddr, vaddr + size)`.
- Full Capstone Thumb-2 census across all `37,576` `.ARM.exidx`/export function regions (`0x00193560..0x0095dd74`):
  - `31,933` `decoded_body`, `2,832` `trivial_leaf` (`<= 12` insns, no calls), `2,759` `short_wrapper` (`<= 12` insns with calls), `52` `partial_or_large` (`> 4096` B or non-terminating within window).
- Shard `functions` counts were updated for the `1,809` `located` export-backed functions across `M1A`..`M9R` (`located: 1,809 -> 0`, `decompiled: 7,482 -> 9,012`, `spec_ready: 1,144 -> 1,423`), while preserving `M9R` `functions.unmapped == 27,141` to keep the E2745/E2751/E2753 `elf_linked_specs.check_internal_shards` invariant intact.

## Verification

- `python -m tools.research.libmpr_dashboard --out docs/libmpr-map --check` -> `libmpr shards ok: {'abi': 12, 'exports': 3020, 'tags': 998, 'functions': 37576, 'imports': 586}, overall 50.09 %`
- `python -m tools.research.render_libmpr_status --check` -> exit `0`
- `python -m unittest tests.test_libmpr_phase0 tests.test_libmpr_tail_witnesses tests.test_elf_linked_internal -q` -> `32` tests (`1` skipped shallow-checkout test), `OK`
