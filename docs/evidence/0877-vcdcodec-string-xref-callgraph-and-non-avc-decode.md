# E0877: `vcd_firmware.bin` Static String Xref, Callgraph Attribution, and `Q-C2D-1` / `Q-C9R-1` Decode

- **Date:** 2026-12-07
- **Target:** `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin`
  - **SHA-256:** `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2`
  - **Size / Base:** `5,445,340` B, flat MIPS32LE KSEG0 `0x80000000..0x805316dc`, `$gp = 0x802f2920` (loaded at `0x80004314`)
- **Receipt:** `artifacts/tests/tier1-vcdcodec-e0877/receipt.json` (SHA-256 `6a5d41454f764836bcfad640fc81ea579337a65bb6e8c813f40c2e371236cc2e`)
- **Dashboard Result:** `#vcdcodec` maturity `16.56 %` -> **`29.93 %`** (`questions` `12/12 DECOMPILED` `60.00 %`, `functions` `20.72 %`, `strings` `28.54 %`, `anchors` `60.00 %`, `containers` `0.00 %`)

## 1. Objective 1: Closing `Q-C2D-1` and `Q-C9R-1`

### 1.1 `Q-C2D-1`: `cmd_adaptor_venc.cxx` `CodecType` 0/1/2 Dispatch (`0x800ee244`) & VDEC Channel Guard (`0x80107930`)

Static string xref analysis across all `1,937` NUL-terminated printable strings (`STRING_MIN = 6`) shows **zero** references to `jpeg`, `aac`, `ac3`, `lpcm`, `dd51`, `a3d`, `a3e`, or `seg` inside `vcd_firmware.bin`. Those 18 `C2D` SABIN containers are external ZIMA/SPU overlays. Inside `vcd_firmware.bin`, the `cmd_adaptor_*` layer (`cmd_adaptor_vbbdrv.h` via `0x800e1a8c`, `cmd_adaptor_vbb.cxx` via `0x800e9600`, `cmd_adaptor_mbpdrv.cxx` via `0x800eff20`, `cmd_adaptor_util.cxx` via `0x800f0158`) and `cmd_adaptor_venc.cxx` (`0x8019015c`) implement video codec adaptation:

- **`0x800ee244` (`cmd_adaptor_venc.cxx` `StreamConf.CodecType` dispatcher, `DECOMPILED`):**
  - Reads `enc_conf+0x0c` (`StreamConf` bus address), translates to KSEG0 `$s1` via the `0x80660000` / `0x1e000000` -> `0x80000000` window (or `subu` with `*(0x80660004)`).
  - Loads `u8 $v1 = *($s1)` (`StreamConf.CodecType`):
    - `CodecType == 1` (`0x800ee2cc: beq $v1, $s0, 0x800ee424`): calls `0x800eedc4` (`DECOMPILED`), which translates `BasebandConf` (`+0x08`) and `StreamConf` (`+0x0c`), asserts `StreamConf.CodecType == 1` (`cmd_adaptor_venc.cxx` line `0x29d` = 669), and calls shared helper `0x800ee5bc($a0=ctx, $a1=BasebandConf.InputFormat, $a2=enc_conf[0])`.
    - `CodecType == 2` (`0x800ee2e0: beq $v1, $v0, 0x800ee378`): calls `0x800ee664` (`DECOMPILED`), which translates `BasebandConf` and `StreamConf`, asserts `StreamConf.CodecType == 2` (`cmd_adaptor_venc.cxx` line `0x1ae` = 430), and calls `0x800ee5bc`.
    - `CodecType == 0` (`0x800ee3cc: bnel $v1, $zero, 0x800ee2ec`): calls `0x800ef5d4` (which calls `0x800ee5bc` at `0x800ef684`, and `0x800318a8` at `0x800ee414`).
    - Any other `CodecType`: branches to `0x800ee2ec` and invokes `0x80006cec` with `(false)` (`0x802ebe18`), `cmd_adaptor_venc.cxx`, line `0x12d` (301).
- **`0x80107930` (`DECOMPILED`):** VDEC channel guard asserting `ch < MaxDecodeChannel` (`0x801943c4`) via `0x80006cec` (line `0x63`), reading hardware timer `0xbe0000ac` and logging channel state via `0x8011a168`.

### 1.2 `Q-C9R-1`: Central SPU Assertion Handler (`0x80006cec`, `0x80006d38`) & Residue Triage

- **`0x80006cec` (`DECOMPILED`, `4,435` `JAL` call sites across `vcd_firmware.bin`):**
  - Central SPU assertion/fatal-log entry (`addiu $sp, $sp, -0xb0`). Accepts `$a0` = assertion expression string, `$a1` = source file path string, `$a2` = source line number, `$a3` = caller `$ra`.
  - Formats into `$sp+0x10` via `0x8011c8b4`, calls `0x800f77a8($a0=0, $a1=file, $a2=line)`, and halts/suspends via `0x80119878($a0=1)`.
- **`0x80006d38` (`DECOMPILED`):** Companion fatal type-2 handler (`addiu $a1, $zero, 2` -> `0x8011b528`, `0x800083e8`, `0x80119878(1)`).
- **Multi-processor layout revealed by `572` source-file strings:**
  - **SPU** (`../BSP/FPGA_IMOLA/*`, `../../Spu/control/*`, `vbb_drv.cxx`, `vdec_top.cxx`, `avcdec_ctrl.cxx`, `hevcdec_ctrl.h`, `mpgdec_ctrl.cxx`, `cmd_mgr.cxx`, `mbp_drv.cxx`, `boot_rdv.cxx`): strings in `0x8016fe00..0x80196000` and `0x802ea920..0x802ec400`.
  - **MBP** (`mbp_isr.c`, `../../Mbp/Enc/{AVC,MPEG2,HEVC}/*`, `dec_{avc,hevc,mpg}_decode.c`): strings in `0x8052bd40..0x8052da00`.
  - **VDC/VLD/MPE** (`vdc_master.c`, `dec_mpe.c`, `vld_4k_master.c`, `vdec_bsio.c`, `dec_{avc,hevc,mpg}_mpe.c`): strings in `0x80530c00..0x805316dc`.

## 2. Objective 2: Full Static String Xref Scan (`1,937` Strings)

Using linear per-function `lui`+`addiu`/`ori` and `$gp`-relative (`0x802f2920`) propagation plus bounded CFG propagation across all `11,764` candidate functions:
- **Xref-pinned strings:** **`1,499 / 1,937` (`77.39 %`)**
  - **`DECOMPILED` (`509`):** Xref-pinned source-file path arguments (`*.c`, `*.cxx`, `*.cpp`, `*.h`) passed to `0x80006cec` / module identifiers and strings directly referenced in `E0877`-decoded functions (`0x800ee244`, `0x800ee664`, `0x800eedc4`, `0x80107930`, `0x80006cec`).
  - **`LOCATED` (`990`):** Xref-pinned strings with exact referencing function(s) and instruction PC(s).
- **`UNMAPPED` (`438`):** Strings with no static xref found (e.g., header metadata `SW_VER_12_21_31_0` at `0x80000010`, instruction-byte coincidences in `.text`, and unreferenced/compiled-out assert literals).

## 3. Objective 3: Full Static Callgraph & Function Verification (`11,764` Functions)

Across the `11,764` candidate MIPS32 functions (`9,951` `addiu $sp,$sp,-imm` prologues, `3,909` `JAL` targets; `26,247` total `JAL` edges):
- **Verified functions:** **`9,693 / 11,764` (`82.40 %`)** (`8,598` `JAL` target / KSEG0 vtable target / `JAL` caller, `6,884` `jr $ra` epilogue, `3,280` string-xref or MMIO `0xbf000000..0xbf100000` access).
  - **`DECOMPILED` (`42`):** `36` prior (`E0815`/`E9566`) + `6` newly decoded in `E0877` (`0x800ee244`, `0x800ee664`, `0x800eedc4`, `0x80107930`, `0x80006cec`, `0x80006d38`).
  - **`LOCATED` (`9,651`):** Callgraph/epilogue/xref-verified and attributed across `C1A..C9R`.
- **`UNMAPPED` (`2,071`):** Candidates lacking callgraph, `jr $ra`, string-xref, and MMIO verification (primarily mid-function stack adjustments or data/table words).

## 4. Objective 4: SABIN Container Negative Scan (`58` Containers) & Ceiling

Static searches across `vcd_firmware.bin`, `nflasha15_unpacked/lib/libmpr.so`, `nflasha3_unpacked/av-cam.bin`, and all non-`sabin/` files in `nflasha15_unpacked/` found **0** static filename/header-ID loader tables referencing the `58` `sa_*.bin` containers (`vcd_firmware.bin`: `0`, `libmpr.so`: `0`, `nflasha15_unpacked`: `0`; `av-cam.bin` had only 3 unrelated driver/log strings `fc_sa_frc2_drv.cpp`, `SA_CECIL_EXPORT_ERR_CODE`, `Stage_SA_SPICA` and 1 false-positive substring `sa_star`). All `58` containers remain `UNMAPPED` (`0.00 %`).

**Observed Static Ceiling (`29.93 %`):** With `containers` (`20%` weight) at `0.00 %`, `anchors` (`15%`) and `questions` (`15%`) capped at `60.00 %` (`DECOMPILED`), and `functions` (`30%`) / `strings` (`20%`) dominated by `LOCATED` (`0.25` maturity) rather than bulk `DECOMPILED` (`0.60`), `29.93 %` is the honest binary-grounded static ceiling without decompiling thousands of individual residue functions or locating an external SABIN loader table.
