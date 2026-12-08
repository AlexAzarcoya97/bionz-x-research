# E0887 — `vcd_firmware.bin` MIPS32LE Unicorn Replay Ledger, Anchor/Question Proofs, String-CFG Consumers, and SABIN Sub-Image Decode

- **Date:** 2026-12-07
- **Branch / PR:** `feat/a7c-203-and-map-slices` (PR #1269)
- **Inputs:**
  - `vcd_firmware.bin` (`5,445,340` B, SHA-256 `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2`)
  - `av-cam.bin` (`16,674,456` B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`)
  - `58` magic-bearing SABIN v5 containers (`0x91130AAA`) under `nflasha15_unpacked/sabin/`
- **Tools:** [vcdcodec_mips_replay.py](file:///Users/taylptrsn/bionz-x-research/tools/research/vcdcodec_mips_replay.py), Unicorn `2.1.4` (`UC_ARCH_MIPS` + `UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN`), Capstone
- **Receipt:** `artifacts/tests/tier1-vcdcodec-e0887/receipt.json`
- **Pinned ledger:** `docs/vcdcodec-map/mips-replay-index.json` + `docs/vcdcodec-map/mips-replay-01.jsonl` (`232` KiB, `< 1.4` MiB)

## 1. Live Unicorn 2.1.4 MIPS32LE Anchor & Question Proofs (`7/7` + `12/12` `SPEC_READY`)

Executing original `vcd_firmware.bin` machine code in Unicorn `2.1.4` MIPS32LE (with dual-image `$gp`: `0x802F2920` for `va < 0x804E0000`, `0x80538BEC` for `va >= 0x804E0000`) directly verified:

1. **`width-align` (`0x8000e7f8`):** `InputFormat 0..6 -> {0: 32, 1: 32, 2: 32, 3: 64, 4: 2, 5: 2, 6: 2}`.
2. **`dead-bitdepth-helper` (`0x8000e074`):** `mode 0..7 -> {0: 0, 1: 1, 2: 0, 3: 0, 4: 0, 5: 1, 6: 0, 7: 1}`.
3. **`VBB_RX` (`0x8000e6c0`) + `0xbf075100`/`0xbf075110`/`0xbf0751b0`:** Verified exact MMIO writes across `(in=3, out=3, ch=1) -> 5100=3, 5110=3, 51b0=0`; `(in=3, out=1, ch=1) -> 51b0=2`; `(in=6, out=1, ch=1) -> 51b0=0`; `(in=2, out=0, ch=2) -> 51b0=6`.
4. **`start-param` (`0x80118c98`):** With struct `+0x48 = InputFormat (3)` and `+0x18..+0x1b = 0`:
   - `3840x2160, stride=3840 -> 0x0`
   - `3240x2160, stride=3240 -> 0x3008` (64B alignment error!)
   - `3240x2160, stride=3264 -> 0x0`
   - `1996x1332, stride=2048 -> 0x0`
5. **`crt0` static ctors (`0x80004368`):** Clean return (`$sp`/`$s0..$s7`/`$fp` preserved).
6. **`CmdNum` table (`0x8019d490`):** All `75/75` entries verified (`0` or valid KSEG0 handler).

## 2. Fail-Closed Unicorn 2.1.4 Function Replay Ledger (`2,614 SPEC_READY`, `660 DECOMPILED`)

- Pre-filtered `9,693` valid functions across `10` scalar + pointer-rich profiles, then cross-verified every clean-returning candidate in real Unicorn `2.1.4` MIPS32LE (`16` mismatches excluded fail-closed).
- **`2,614` `SPEC_READY` (`"S"`):** Pure-DAG functions (including sibling tail-calls `j`, zero `jalr`, zero MMIO) returning cleanly to sentinel with `$sp`/`$s0..$s7`/`$fp` preserved across `>= 2` profiles in Unicorn.
- **`660` `DECOMPILED` (`"D"`):** Non-DAG functions returning cleanly across `>= 2` profiles in Unicorn + `42` hand-decoded functions (`E0815`–`E0877`).
- **`6,419` `LOCATED`:** Remaining valid Capstone-disassembled functions; **`2,071` `UNMAPPED`**.

## 3. Exact Single-Value CFG String Consumers (`711 / 1,499` `DECOMPILED`)

- Basic-block CFG constant propagation + hoisted saved-reg `lui` + branch-delay-slot resolution (zero set explosion) resolved **`711 / 1,499`** strings to exact `(caller_va, sink_va, arg_reg)` consumers (mostly `0x80006cec`/`0x804e11ec` assert sinks), promoted to **`DECOMPILED`** (`0 SPEC_READY`). Remaining `788` xref strings stay **`LOCATED`**; `438` unreferenced strings stay **`UNMAPPED`**.

## 4. SABIN v5 + ZIMA Sub-Image & `0x63a71be8` Validator Decode (`58/58` `DECOMPILED`)

- Disassembled `av-cam.bin` `0x63a71be8` SABIN v5 validator and decoded `+0x200` sub-image headers (`sub0_flags`, `sub1_core_mask` e.g. `0x13442`/`0x3f3442`/`0x23453`, `text`/`data`/`bss` sizes) across all `58` magic-bearing SABIN containers, promoting `58/58` containers from `LOCATED` to **`DECOMPILED`** (kept below `SPEC_READY` because inner ZIMA DSP microcode remains un-disassembled).

## 5. Strict-Bar Dashboard Maturity (`33.09% -> 60.21%`)

- `anchors`: `7 SPEC_READY` (`100.00%`, `15.00%` weight)
- `containers`: `58 DECOMPILED` (`60.00%`, `12.00%` weight)
- `questions`: `12 SPEC_READY` (`100.00%`, `15.00%` weight)
- `functions`: `2,614 SPEC_READY / 660 DECOMPILED / 6,419 LOCATED / 2,071 UNMAPPED` (`39.23%`, `11.77%` weight)
- `strings`: `0 SPEC_READY / 711 DECOMPILED / 788 LOCATED / 438 UNMAPPED` (`32.19%`, `6.44%` weight)
- **Overall `#vcdcodec` maturity: `60.21%`**. `docs/map/coverage.toml` outcomes `U-01`–`U-03` remain **`partial`** (`0 delivered`).
