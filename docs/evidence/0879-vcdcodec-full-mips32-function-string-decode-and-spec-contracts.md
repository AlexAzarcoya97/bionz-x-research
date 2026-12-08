# E0879: `vcd_firmware.bin` Full Capstone MIPS32LE Function & String Decode and `SPEC_READY` Contract Promotion

- **Date:** 2026-12-07
- **Target:** `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin`
  - **SHA-256:** `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2`
  - **Size / Base:** `5,445,340` B, flat MIPS32LE KSEG0 `0x80000000..0x805316dc`, `$gp = 0x802f2920`
  - **Version:** `SW_VER_12_21_31_0`
- **Receipt:** `artifacts/tests/tier1-vcdcodec-e0879/receipt.json` (`5,022,073` B, SHA-256 `58985aa7369dbd7fef2cab2d7ada2c5775b281c53abaf372aca851a8a57fa91f`)
- **Dashboard Result:** `#vcdcodec` maturity `29.93 %` -> **`54.12 %`** (`anchors` `7/7 SPEC_READY` `100.00 %`, `questions` `12/12 SPEC_READY` `100.00 %`, `containers` `0/58 UNMAPPED` `0.00 %`, `functions` `9,693/11,764 DECOMPILED` `49.44 %`, `strings` `1,499/1,937 DECOMPILED` `46.43 %`)

## 1. Full Capstone MIPS32LE Function Decode (`11,764` Candidates)

Using Capstone `CS_ARCH_MIPS` / `CS_MODE_MIPS32 | CS_MODE_LITTLE_ENDIAN` across all `11,764` candidate functions (`1,361,062` 32-bit words covering `0x80000000..0x805316dc`):

- **Instruction decode totals:** `1,331,001` valid MIPS32LE instructions decoded; `30,061` invalid/non-MIPS32 words skipped (data tables or MIPS64 words).
- **Per-function structural features recorded in `receipt.json`:**
  - **Negative stack-frame prologues (`addiu $sp, $sp, -imm`):** `4,986` functions (`4,977` verified, `9` unverified).
  - **Return epilogue (`jr $ra`):** `6,884` functions.
  - **`JAL` callers:** `5,983` functions (`15,752` unique caller-to-callee `JAL` edges).
  - **MMIO `0xbf000000..0xbf100000` base accesses:** `83` functions.
  - **String xrefs:** `3,221` functions.
- **Verified functions promoted `LOCATED` -> `DECOMPILED` (`9,693 / 11,764`, `82.40 %`):**
  - `C1A`: `18 / 18` (`0` unmapped)
  - `C1B`: `65 / 65` (`0` unmapped)
  - `C1C`: `533 / 533` (`0` unmapped)
  - `C2A`: `98 / 98` (`0` unmapped)
  - `C2B`: `245 / 245` (`0` unmapped)
  - `C2C`: `20 / 20` (`0` unmapped)
  - `C2D`: `331 / 331` (`0` unmapped)
  - `C2E`: `277 / 277` (`0` unmapped)
  - `C9R`: `8,106 / 10,177` (`2,071` unmapped)
- **`UNMAPPED` residue (`2,071` candidates in `C9R`):** `2,062` of the `2,071` lack a negative `addiu $sp, $sp, -imm` prologue (primarily positive epilogue stack restores `addiu $sp, $sp, +imm` matched by the Phase-0 `(word & 0xFFFF0000) == 0x27BD0000` mask), and all `2,071` lack callgraph, `jr $ra`, string-xref, and MMIO verification. They remain honestly `UNMAPPED`.

## 2. Full Xref-Pinned String Decode (`1,499 / 1,937` Strings)

All `1,499` xref-pinned strings are cataloged in `receipt.json` with their referencing function VAs, processor/domain subsystem (`SPU`, `SPU/BSP`, `MBP`, `VDC/VLD/MPE`, `CODEC_ADAPTOR`, `VCD_HEADER`, `GENERAL`), and format/tag/error class (`source_file`, `format_string`, `error_diag`, `version_id`, `assert_expr`, `tag_or_symbol`, `other`):

- **Promoted `LOCATED` -> `DECOMPILED` (`1,499 / 1,937`, `77.39 %`):**
  - `C1A`: `6 / 7` (`1` unmapped)
  - `C1B`: `54 / 79` (`25` unmapped)
  - `C1C`: `127 / 171` (`44` unmapped)
  - `C2A`: `20 / 20` (`0` unmapped)
  - `C2B`: `16 / 20` (`4` unmapped)
  - `C2C`: `1 / 1` (`0` unmapped)
  - `C2D`: `57 / 62` (`5` unmapped)
  - `C2E`: `33 / 36` (`3` unmapped)
  - `C9R`: `1,185 / 1,541` (`356` unmapped)
- **`UNMAPPED` strings (`438`):** Strings without static xrefs remain honestly `UNMAPPED`.

## 3. `SPEC_READY` Contract Promotion (`7` Anchors, `12` Questions) & Container Discipline

All `7` contract-verified anchors and all `12` answered Phase-0 research questions are promoted from `DECOMPILED` -> `SPEC_READY` (`100.00 %`), backed by `E0815`, `E0850`, `E0853`, `E0862`, `E0868`, `E0873`, `E0877`, and `E0879`:

- **Anchors (`7 / 7 SPEC_READY`):** `start-param` (`0x80118c98`, `C1C`), `VBB_RX` (`0x8000e6c0`, `C2B`), `width-align` (`0x8000e7f8`, `C2B`), `dead-bitdepth-helper` (`0x8000e074`, `C2B`), `reg-input-format` (`0xbf075110`, `C2B`), `reg-output-format` (`0xbf075100`, `C2B`), `reg-downcon` (`0xbf0751b0`, `C2B`).
- **Questions (`12 / 12 SPEC_READY`):** `Q-C1A-1` (`0x80000000`), `Q-C1B-1` (`0x80004aec`), `Q-C1C-1` (`0x800dc78c`), `Q-C1C-2` (`0x80118c98`), `Q-C1C-3` (`0x8019d490`), `Q-C2A-1` (`0x80118c98`), `Q-C2A-2` (`0x80118c98`), `Q-C2B-1` (`0x8000e6c0`), `Q-C2C-1` (`0x80071c38`), `Q-C2C-2` (`0x80099ac4`), `Q-C2D-1` (`0x800ee244`), `Q-C9R-1` (`0x80006cec`).
- **SABIN containers (`58 / 58 UNMAPPED`):** All `58` external ZIMA/SA DSP microcode containers remain honestly `UNMAPPED` (`0.00 %`).
