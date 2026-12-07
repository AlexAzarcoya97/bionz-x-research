# E9566 - vcd_firmware.bin F01: VENC rate, VBV and GOP limit setters located (no symbolic names)

- **ID:** E9566
- **Date:** 2026-12-06
- **Scope:** 100% offline, read-only static analysis of `vcd_firmware.bin` (MIPS32LE, base `0x80000000`). No camera, USB, `/dev/mem`, emulator run, Ghidra server or Git remote was touched. The image was read from the existing ILCE-6400 extraction through a host-local, git-ignored symlink; no firmware, string dump or `artifacts/` output is committed.
- **Evidence Tags:** `[O]` direct observation from binary bytes or disassembly; `[I]` inference grounded in `[O]`; `[A]` assumption or open boundary not directly observable offline.

---

## 1. Executive Verdict

Frontier F01 of `docs/map/sources/vcdcodec.toml` asked for the bitrate, VBV and GOP limit setters of `vcd_firmware.bin`. All three families are now located at instruction level (`[O]`):

| Family | Entry function | Object / fields | Hard-coded limits | Evidence |
|---|---|---|---|---|
| Rate target pair | `0x80049ba4` (rate-object build/apply vtable slot 5) | `0x2d9`, `0x2dc`, `0x2e0`, `0x2e4`, `0x2e8` | 362 / 5792 or 1448 / 23170 | §3, §5 |
| Rate integrator | `0x80047a70` (0x11c B) | `lb 0x2f(param)`, `0x2dc`, `0x2e0`/`0x2e4`/`0x2e8`, output `0x0/0x4/0x8` | `/100` gain, ±2 window | §4 |
| VBV / HRD | `0x8007fd58` (0x14c B) plus `0x8007fedc`, `0x8007ff00`, `0x8007ff6c`, `0x8007ffa4` | `+0x1`, `+0x4`, `+0x8`, `+0xc`, `+0x10`, `+0x14`, `+0x18`, `+0x1c`, `+0x20`, `+0x24`, `+0x28`, `+0x2c`, `+0x30` | 90,000 divisor; 800,000,000 and 5,400,000 initialisers | §6 |
| GOP length / multiplier | `0x80070508` (0x84 B), forwarded by `0x80070b94` → `0x8006ffac` | `0xe8+0x4`, `+0x6`, `+0x8`, `+0xc`, `+0x10`, `+0x14` | length must be `1..0xffff` | §7 |

**Documented negative (`[O]`):** the image has no symbol table and no string names any VBV, bitrate or GOP-length field. A full-image printable-string scan found 10,185 strings and exactly 15 case-insensitive `vbv`/`bitrate`/`bit_rate`/`gop` hits: 12 source-file paths, two `hasApplyUserDataGop` assert expressions and one `m_config_param->GopDtq == id` assert expression. There are **0** `vbv` and **0** `bitrate`/`bit_rate` strings. Every setter above is therefore reached only through numeric struct offsets and vtable slots, not by a named field lookup; the string/name method is the documented failure (§8).

The four rate constants are exactly entries of the exponential QP scale ladder at `0x8019bac0` (`[O]`), at indices 27/39 and 51/63; that identification, not a byte-rate, is what the values encode (§5).

---

## 2. Input Identity and Toolchain

### 2.1 Input (`[O]`)

| Property | Value |
|---|---|
| Path | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin` |
| SHA-256 | `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2` |
| Size | 5,445,340 bytes |
| Base / format | `0x80000000` / MIPS32 little-endian |
| Version string | `SW_VER_12_21_31_0` |

The hash and size were re-read immediately before this record was written:

```bash
shasum -a 256 firmware/extracted_a6400/.../codec/vcd_firmware.bin
# 18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2
stat -f '%z bytes' firmware/extracted_a6400/.../codec/vcd_firmware.bin
# 5445340 bytes
```

### 2.2 Tool deviation (`[O]` / `[A]`)

Ghidra is not installed on this host, so the planned Ghidra MCP import could not run. Receipt:

```bash
python3 -m tools.research.ghidra_mcp env --json
# "ghidra_home": "/opt/homebrew/opt/ghidra/libexec",
# "ghidra_home_exists": false,
# "jar_exists": false,
# "project_exists": false
```

Deviation: disassembly was done with Capstone 5.0.7 from `/Users/taylptrsn/bionz-x-research/venv/bin/python`, MIPS32LE, `detail=True`, `skipdata=True`, discarding instructions with `id == 0`. Function start/size addressing came from a **host-local, disposable** indexer run under `/tmp/vcdre/index/` (SQLite `function(va,size,origins)`); the committed shards and `denominators.json` were not regenerated. This gives instruction-level evidence but not a decompiler: no C-level type or variable names are claimed anywhere in this record.

Boundary `[A]`: four words inside `0x8007ff00` (`0x8007ff40..0x8007ff4c`) are rejected by the MIPS32 decoder and decode only in MIPS64 mode as `dadd $a1,$a1,$a2`, `dadd $v0,$v0,$a2`, `daddu $a1,$a3,$a1`, `daddu $v0,$a3,$v0`. The same image also contains 965 `dadd`, 421 `daddu`, 1,814 opcode-`0x19`, 2,705 opcode-`0x3f` and 30 opcode-`0x37` words, so the "MIPS32LE" label inherited from E0815 should be re-examined before any future full-image decode. This record uses the register effect only where the surrounding MIPS32 instructions make it unambiguous, and does not claim the CPU's true ISA.

All 12 functions graded here were decoded across their whole recorded byte range: each starts with its recorded prologue and ends with a `jr $ra` (plus its delay slot), and no word inside any range is unexplained padding. The only words the MIPS32 decoder rejects are the MIPS64 `dadd`/`daddu` words named above plus isolated MIPS64 words at `0x80047ab4/ac4/b20/b24/b30/b38/b3c/b44`, `0x8007fd68` and `0x80080d1c`; every one disassembles as a 2-operand `//`-style MIPS64 arithmetic instruction in MIPS64 mode, not as data. This raises, but does not settle, whether the image is mixed-ISA.

Map-first (`[O]`): `python -m tools.research.knowledge_map query 0x80049ba4` returned "No map entry"; `query vcdcodec` returned VCD01-VCD10 and the existing entities. No mapped claim was retracted or contradicted by this pass; the new claims are additive.

---

## 3. Rate-Apply Function `0x80049ba4`

`0x80049ba4` is reached through `jalr` from the rate-object vtable `0x801978fc..0x8019793c` (build slot `0x80049144`, apply slot `0x80049ba4`), and directly by `jal` from `0x80067844`, `0x8007d864` and `0x8008baac`. The vtable dispatch is not a C++ symbol lookup; the slot is the contract.

### 3.1 Target pair (`[O]`)

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x80049c0c` | `05002292` | `lbu $v0,5($s1)` | selector byte |
| `0x80049c10` | `dd014014` | `bnez $v0,0x8004a388` | branch to the alternate pair |
| `0x80049c18` | `6a010224` | `addiu $v0,$zero,0x16a` | 362 |
| `0x80049c1c` | `a0160324` | `addiu $v1,$zero,0x16a0` | 5792 |
| `0x80049c20` | `e00202ae` | `sw $v0,0x2e0($s0)` | store 362 |
| `0x80049c24` | `e40203ae` | `sw $v1,0x2e4($s0)` | store 5792 |
| `0x80049c28` | `d90200a2` | `sb $zero,0x2d9($s0)` | offset byte = 0 |
| `0x8004a388` | `d90202a2` | `sb $v0,0x2d9($s0)` | offset byte = selector byte |
| `0x8004a38c` | `a8050324` | `addiu $v1,$zero,0x5a8` | 1448 |
| `0x8004a390` | `825a0224` | `addiu $v0,$zero,0x5a82` | 23170 |
| `0x8004a394` | `e00203ae` | `sw $v1,0x2e0($s0)` | store 1448 |
| `0x8004a398` | `0b270108` | `j 0x80049c2c` | rejoin |
| `0x8004a39c` | `e40202ae` | `sw $v0,0x2e4($s0)` | store 23170 (delay slot) |

### 3.2 Derived fields (`[O]`)

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x80049c38` | `23100200` | `negu $v0,$v0` | negate the offset byte |
| `0x80049c3c` | `dc0202ae` | `sw $v0,0x2dc($s0)` | signed gain/offset |
| `0x80049c40` | `10002392` | `lbu $v1,0x10($s1)` | message byte 0x10 |
| `0x80049c44` | `e80203ae` | `sw $v1,0x2e8($s0)` | operating-point seed |

So the apply step writes exactly one of two pairs into `0x2e0`/`0x2e4`, seeds `0x2e8` from parameter byte `0x10`, and mirrors the `0x2d9` selector as its negation in `0x2dc`. It performs no division and reads no measured bit count; the loop that uses these fields is `0x80047a70`.

`[I]` The pair plus `0x2e8` is a three-level rate operating point: the selector chooses the coarse pair (`0x2e0`/`0x2e4` = 1448/23170) and the default pair is (362/5792); `0x2e8` is the per-configuration starting value. The pair choice is not a bitrate in bytes/s: §5 identifies all four constants as QP-ladder scales.

---

## 4. Rate Integrator `0x80047a70`

`0x80047a70` is called by `jal` from `0x800477f4` and `0x80048310`; its `$s1 = $a1 + 0xfa0` and vtable calls show it receives the same parameter block plus a rate object.

### 4.1 Inputs and gain (`[O]`)

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x80047a98` | `a00fb124` | `addiu $s1,$a1,0xfa0` | parameter sub-block |
| `0x80047aa0` | `1c00278e` | `lw $a3,0x1c($s1)` | rate-object pointer |
| `0x80047aa4` | `2f00b080` | `lb $s0,0x2f($a1)` | signed per-frame measure |
| `0x80047aa8` | `dc02a58c` | `lw $a1,0x2dc($a1)` | signed offset |
| `0x80047ab8` | `3800628c` | `lw $v0,0x38($v1)` | vtable slot 0x38 |
| `0x80047abc` | `33000324` | `addiu $v1,$zero,0x33` | argument 51 |
| `0x80047ac0` | `09f84000` | `jalr $v0` | returns `$s2` (gain) |
| `0x80047ad4` | `2400628c` | `lw $v0,0x24($v1)` | vtable slot 0x24 |
| `0x80047ad8` | `09f84000` | `jalr $v0` | returns a byte |
| `0x80047ae0` | `ff004230` | `andi $v0,$v0,0xff` | normalize |
| `0x80047ae8` | `29004010` | `beqz $v0,0x80047b90` | choose pair |
| `0x80047aec` | `1f85a534` | `ori $a1,$a1,0x851f` | `$a1 = 0x51eb851f` (÷100 magic) |

### 4.2 Integration and output (`[O]`)

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x80047af0` | `e802848e` | `lw $a0,0x2e8($s4)` | base = 0x2e8 |
| `0x80047af4` | `23180402` | `subu $v1,$s0,$a0` | measured − base |
| `0x80047af8` | `18007200` | `mult $v1,$s2` | × gain |
| `0x80047b00` | `18006500` | `mult $v1,$a1` | ÷100 magic |
| `0x80047b0c` | `43110200` | `sra $v0,$v0,5` | quotient |
| `0x80047b18` | `21808200` | `addu $s0,$a0,$v0` | base += quotient |
| `0x80047b2c` | `feff0426` | `addiu $a0,$s0,-2` | lower target |
| `0x80047b34` | `02001126` | `addiu $s1,$s0,2` | upper target |
| `0x80047b40/50/60` | `8bf0000c` | `jal 0x8003c22c` | 3× ladder lookup |
| `0x80047b48/58/68` | `0000a2ae` `0400a2ae` `0800a2ae` | `sw $v0,0/4/8($s5)` | write target triple |

The alternate selector path is `0x80047b90..0x80047bd0`:

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x80047b9c` | `3000628c` | `lw $v0,0x30($v1)` | vtable slot 0x30 |
| `0x80047bb0` | `05004010` | `beqz $v0,0x80047bc8` | choose lower pair |
| `0x80047bb8` | `e402828e` | `lw $v0,0x2e4($s4)` | reference |
| `0x80047bbc` | `e802848e` | `lw $a0,0x2e8($s4)` | base |
| `0x80047bc4` | `23188200` | `subu $v1,$a0,$v0` | base − reference |
| `0x80047bc8` | `e002828e` | `lw $v0,0x2e0($s4)` | reference |
| `0x80047bd0` | `e402848e` | `lw $a0,0x2e4($s4)` | base |

Both paths rejoin at `0x80047af8`; the only difference is which stored field supplies the base and the reference. The output triple is `ladder[s0-2]`, `ladder[s0]`, `ladder[s0+2]` through `0x8003c22c` (§5), so the integrator emits three quantiser scales around a moving operating point.

`[A]` The semantic identity of `$s2` (vtable slot `0x38` with argument `0x33`) and of the byte returned by slots `0x24`/`0x30` is not established here; the slot implementations were not traced. The `0x2f` producer (which writes the signed per-frame byte before this function reads it) is also open, as are the callers `0x800477f4`/`0x80048310` beyond their call sites.

---

## 5. The QP Scale Ladder at `0x8019bac0`

`0x8003c22c` is the shared lookup:

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x8003c244` | `3400222a` | `slti $v0,$s1,0x34` | index must be < 52 |
| `0x8003c264` | `ff007030` | `andi $s0,$v1,0xff` | offset byte |
| `0x8003c268` | `21183002` | `addu $v1,$s1,$s0` | `index = value + offset` |
| `0x8003c26c` | `1a80023c` | `lui $v0,0x801a` | base high |
| `0x8003c270` | `c0ba4224` | `addiu $v0,$v0,-0x4540` | `0x8019bac0` |
| `0x8003c274` | `80180300` | `sll $v1,$v1,2` | word index |
| `0x8003c27c` | `0000628c` | `lw $v0,($v1)` | 32-bit ladder entry |

There is no mask after the load, so the caller's value plus the offset byte must stay inside the structure.

### 5.1 Exact contents (`[O]`)

Entries `0x00..0x40` (65 entries) are **exactly** `floor(16 × 2^(i/6))`; all 65 match, with no deviation:

| Index (QP) | Value | Decimal | Ladder identity |
|---|---|---|---|
| `0x00` | `0x10` | 16 | `16 × 2^0` |
| `0x06` | `0x20` | 32 | `16 × 2^1` |
| `0x0c` | `0x40` | 64 | `16 × 2^2` |
| `0x12` | `0x80` | 128 | `16 × 2^3` |
| `0x18` | `0x100` | 256 | `16 × 2^4` |
| `0x1b` | `0x16a` | 362 | rate pair A low |
| `0x27` | `0x5a8` | 1448 | rate pair B low |
| `0x33` | `0x16a0` | 5792 | rate pair A high |
| `0x3f` | `0x5a82` | 23170 | rate pair B high |
| `0x40` | `0x6597` | 26007 | `floor(16 × 2^(64/6))` |

The four constants written by `0x80049ba4` are therefore the ladder at QP 27/39 (default) and QP 51/63 (alternate). Each pair spans 12 QP = 2 octaves = a factor of 4, which is exactly why 362×4 = 1448 and 5792×4 ≈ 23170.

`[O]` Word `0x41` (`0x8019bbc4`) is the start of a **different** table, not a repeat of the ladder: `16, 17, 18, 20, 21, 23, 25, 27, 29, 32, 35, 37, 40, 44, 47, 51, 56, 60, 65, 70, 76, 82, 89, 96`. Its formula is not derived here; it is only relevant because `0x8003c22c` does not bound the offset byte.

`[I]` The ladder is the standard `16 × 2^(QP/6)` quantiser scale; the "bitrate" setters in §3-§4 therefore set a quantiser-scale operating point, not a byte rate. The selector byte at parameter `+5` shifts the lookup, which is consistent with a QP offset, but the shipped range of that byte is not established here.

---

## 6. HRD / VBV Setters

### 6.1 `0x8007fd58` - channel HRD initialiser (0x14c B)

Called by `jal` from `0x80080c0c` and `0x80080c84` inside `0x80080b38` (0x234 B), once per channel slot (`$a1+0x34*i`) with the frame scale in `$a3 = 0x14($s4)` and stack `0x10 = 0x18($s4)`.

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x8007fd5c` | `6400a38f` | `lw $v1,0x64($sp)` | frame count → `+0x4` |
| `0x8007fd94` | `040003ae` | `sw $v1,4($s0)` | store count |
| `0x8007fd98` | `3003a890` | `lbu $t0,0x330($a1)` | HRD flag |
| `0x8007fda8` | `010008a2` | `sb $t0,1($s0)` | store `+0x1` |
| `0x8007fdb0` | `080002ae` | `sw $v0,8($s0)` | VBV ceiling `+0x8` |
| `0x8007fde8` | `1000a2af` | `sw $v0,0x10($sp)` | dividend low = `+0x4` |
| `0x8007fde0` | `1800aaaf` | `sw $t2,0x18($sp)` | dividend high/scale |
| `0x8007fe38/3c` | `0100083c` `905f0835` | `lui $t0,1` / `ori $t0,$t0,0x5f90` | 90,000 divisor |
| `0x8007fdf0` | `68c8000c` | `jal 0x800321a0` | 64×64÷64 |
| `0x8007fe08` | `180002ae` | `sw $v0,0x18($s0)` | quotient `+0x18` |
| `0x8007fe04` | `1800a200` | `mult $a1,$v0` | `+0x10 × quotient` |
| `0x8007fe1c` | `140005ae` | `sw $a1,0x14($s0)` | product `+0x14` |
| `0x8007fe50` | `68c8000c` | `jal 0x800321a0` | `(+0x4 × +0x28) / 90,000` |
| `0x8007fe60` | `2a104600` | `slt $v0,$v0,$a2` | compare with old `+0x1c` |
| `0x8007fe7c` | `04004050` | `beql $v0,$zero,...` | clamp against `+0x8` |
| `0x8007fe6c/84` | `1c0004ae` / `1c0003ae` | `sw ...,0x1c($s0)` | clamped fullness |
| `0x8007fe80/8c` | `240006ae` | `sw $a2,0x24($s0)` | mirror fullness |

`[O]` After the two comparisons, `+0x1c` and `+0x24` hold the same value: `min(division result, old +0x1c, +0x8)`; the second comparison only lowers it to the `+0x8` ceiling. `+0x18` is the first quotient and `+0x14` is `+0x10 × +0x18`.

`[A]` `+0x10` is read here (`0x8007fdf8`) but is not written by `0x8007fd58` or by `0x8007fedc`; its writer is not identified in this pass.

### 6.2 Rolling helpers (all `[O]`)

| Function | Size | Instructions | Effect |
|---|---|---|---|
| `0x8007fedc` | 0x24 | `lui 0x2faf`/`ori 0x800` → 800,000,000; `lui 0x52`/`ori 0x65c0` → 5,400,000; `sw $zero,0xc` | `+0x1c = +0x24 = 800,000,000`; `+0x28 = 5,400,000`; `+0xc = 0` |
| `0x8007ff00` | 0x6c | `lw 0xfc($a1)`; `ext $v0,$v0,0x1e,1` (bit 30) | if bit 30: `+0x1c = +0x24 = +0x8`, then rejoin the normal tail at `0x8007ff18`; else rolling add |
| `0x8007ff6c` | 0x38 | `$a1 = +0x1c − arg`; `+0x1c = $a1 + +0x14`, clamp to `+0x8` when `+0xc == 0` | writes `+0x1c`; writes `+0x20 = $a1` (the **subtracted** old fullness, not the sum) |
| `0x8007ffa4` | 0x3c | `+0x1c += $a1`, `+0x20 += $a1`, clamp `+0x1c` at `+0x8` when `+0xc == 0` | writes `+0x1c`, `+0x20` |

`0x8007ff00` contains the MIPS64-only four-word sequence described in §2.2. The bit-30 branch goes to `0x8007ff5c`, which loads `+0x8`, stores it to `+0x1c` and `+0x24`, and then `j 0x8007ff18` - it rejoins the normal path rather than ending. The normal path therefore always runs: `$v0 = +0x1c + +0x14 − +0x8`, zeroed when `+0xc != 0` and the value is not positive (`slt`/`sltu`/`and`/`movz`), then `+0x2c = +0x8 + old +0x1c` and `+0x30 = +0x8 + clamped`. On the bit-30 path the two fullness words start at the ceiling, but the `+0x14`/`+0x8` debit still applies.

`0x8007fedc` and the three rolling helpers are called only from the HRD family: `0x8007fd44`, `0x80080e24`, `0x80080e50` (init), `0x80081268`, `0x800812ac` (add), `0x80081540`, `0x80081570` (subtract), `0x800816bc`, `0x800816f0` (add). `0x8007ff00`'s receiver reads `0xfc(param)` bit 30 and nothing else from the parameter block.

`[A]` The units of the two initialisers and of the 90,000 divisor are not established: the arithmetic is verified, but whether `+0x28` is bits, ticks or a VBV size in a 90 kHz timebase is open. The `0x80080b38` loop supplies `+0x8`, `+0x14` and `+0x18` from caller tables (`$s4+0x6cc+0xc*i`, `$s4+0xa98+8*i`) whose contents were not decoded here.

---

## 7. GOP Length and Multiplier Setter

### 7.1 `0x80070508` - AVC GOP apply (0x84 B)

Called only through the codec table range `0x80198f80..0x80199180` (`0x80199034`, `0x801990b8`, `0x8019913c`), not by a direct `jal` from application code.

| Address | Bytes | Instruction | Effect |
|---|---|---|---|
| `0x80070510` | `ff00d330` | `andi $s3,$a2,0xff` | channel/type byte |
| `0x8007051c` | `0c01b124` | `addiu $s1,$a1,0x10c` | GOP parameter block |
| `0x80070540` | `b049040c` | `jal 0x801126c0` | test flag bit 25 |
| `0x80070548` | `8f004014` | `bnez $v0,0x80070788` | bit 25 path (§7.3) |
| `0x80070550` | `9b47040c` | `jal 0x80111e6c` | test flag bit 21 |
| `0x80070558` | `5b004014` | `bnez $v0,0x800706c8` | bit 21 path (§7.3) |
| `0x80070560` | `bb4b040c` | `jal 0x80112eec` | test flag bit 29 |
| `0x80070568` | `09004014` | `bnez $v0,0x80070590` | bit 29 path |
| `0x80070590` | `3b4b040c` | `jal 0x80112cec` | bit-29-gated guest pointer; returns 0 unless bit 29 is set, then converts `lw 4(v0)` |
| `0x800705a0` | `04002296` | `lhu $v0,4($s1)` | GOP multiplier |
| `0x800705ac` | `0000278e` | `lw $a3,($s1)` | GOP length |
| `0x800705cc` | `3b1b000c` | `jal 0x80006cec` | assert, line `0x134` |
| `0x800705dc` | `ffff4234` | `ori $v0,$v0,0xffff` | 0xffff bound |
| `0x800705e0` | `2b104700` | `sltu $v0,$v0,$a3` | reject length > 0xffff |
| `0x800705e4` | `e2ff4014` | `bnez $v0,0x80070570` | early return |
| `0x800705ec` | `e8009026` | `addiu $s0,$s4,0xe8` | GOP record |
| `0x800705fc` | `4078e27c` | `ext $v0,$a3,1,0x10` | `(length >> 1) & 0xffff` |
| `0x80070600` | `18006400` | `mult $v1,$a0` | `lhu +0x2 × multiplier` |
| `0x80070608` | `040004a6` | `sh $a0,4($s0)` | store multiplier |
| `0x80070610` | `1800a200` | `mult $a1,$v0` | `lhu 0xe8 × half-length` |
| `0x8007061c` | `060002a6` | `sh $v0,6($s0)` | store half-length |
| `0x80070624/2c` | `080008ae` / `0c0003ae` | `sw $t0,8($s0)` / `sw $v1,0xc($s0)` | store products |
| `0x80070654` | `45c8000c` | `jal 0x80032114` | 64-bit difference |
| `0x8007065c/60` | `100002ae` / `140003ae` | `sw $v0,0x10($s0)` / `sw $v1,0x14($s0)` | store ratio words |

`[O]` The length limit is exact: the assert admits non-zero length, the `sltu` against `0xffff` rejects anything above 65535, and the stored GOP record field `+0x6` is `(length >> 1) & 0xffff`, so the stored half-length is at most 32767. The product update is skipped when the new `+0x8` equals the old one (`0x80070618 beq $a2,$t0,0x80070690`), i.e. the ratio is recomputed only when the product changes.

### 7.2 `0x80070b94` and `0x8006ffac` (forwarding, `[O]`)

`0x80070b94` (0x58 B) is a parameter forwarder, not a limiter: `lbu $v0,0x12($a1)`; `sltiu $v0,$v0,0x22`; if `>= 0x22` it returns (the `0x80070bf0` tail), otherwise it calls `0x8006ffac` with `$a0`/`$a1` unchanged.

`0x8006ffac` (0xbc B) copies `param+0x11 → obj+0x72`, `param+0x12 → obj+0x73`, `param+0x17 → obj+0x7d`, `param+0x19 → obj+0x7f`; if `(lw obj+0x78 & 0x4200) == 0x4200` it additionally maps param byte `0x11 == 0x77` to `{obj+0x8e, +0x8c, +0x8d} = {1,1,1}`, and `0x11 == 0x59` to `{3,-1,4}`. No length or bitrate constant is written here.

### 7.3 Alternate GOP command shapes (bit 21 and bit 25, `[O]`)

The flags select mutually exclusive command layouts; each path that fails falls through to the next test instead of returning, so the order is bit 25 → bit 21 → bit 29.

| Address | Instruction | Effect |
|---|---|---|
| `0x80070538` | `jal 0x80012ad4` | common entry preparse, independent of the flag layout |
| `0x80070788` | `jal 0x801124c0` | bit-25 command getter (`$a0 = $s1`) |
| `0x80070790` | `beqz $v0,0x80070804` | missing command → assert `NULL != cmd`, line `0x11e` |
| `0x80070798` | `lbu $s0,($s0)` | command kind byte; must equal 1, else fall to bit 21 |
| `0x800707ac` | `lw $v0,0x78($v1)` | vtable slot `0x78`, argument `$s5` |
| `0x800707c0/4` | `j 0x80070550` / `sb $s0,0x962($s4)` | slot failure records `+0x962 = 1`, then the bit-21 test |
| `0x800707c8/cc` | `jal 0x80070224`, `jal 0x800702bc` | refresh the GOP state on success |
| `0x800707d8` | `lbu $v0,0x36($s4)` | requires `+0x36 == 1` and `$s3 != 0`; else fall to bit 21 |
| `0x800707f0` | `lw $v0,0x4c($v1)` | vtable slot `0x4c` |

| Address | Instruction | Effect |
|---|---|---|
| `0x800706c8` | `jal 0x80111c10` | bit-21 command getter (`$a0 = $s1`) |
| `0x800706d0` | `beqz $v0,0x80070764` | missing command → assert `NULL != cmd`, line `0x11e` |
| `0x800706d8/0x800706e0` | `lbu $v0,4($s0)` / `beql $v0,$s2,0x8007075c` | kind 1 → `lhu ($s0)` → `sh → +0x32` |
| `0x800706e8/0x800706ec` | `lbu $v0,5($s0)` / `beql $v0,$s2,0x80070754` | kind 1 at `+5` → `lhu 2($s0)` → `sw → +0x95c` |
| `0x800706fc` | `lw $v0,0x74($v1)` | vtable slot `0x74`, argument `$s5` |
| `0x80070710/4` | `j 0x80070560` / `sb $s2,0x961($s4)` | slot failure records `+0x961 = 1`, then the bit-29 test |
| `0x80070718/20` | `jal 0x80070224`, `jal 0x800702bc` | refresh the GOP state on success |
| `0x80070728` | `lbu $v0,0x36($s4)` | requires `+0x36 == 1` and `$s3 != 0`; else bit-29 test |
| `0x80070740` | `lw $v0,0x4c($v1)` | vtable slot `0x4c` |

So the `0xffff` length bound and the `0xe8` record update described in §7.1 belong to the bit-29 command shape. The bit-25 and bit-21 shapes instead set the `+0x961`/`+0x962` markers and the `+0x32`/`+0x95c` state through vtable slots `0x74`/`0x78`; their payloads carry no length field that this pass observed.

---

## 8. Documented Negative: No Symbolic Bitrate/VBV/GOP Field

Method that failed: string and symbol lookup.

- There is no ELF symbol table in the raw image.
- Full-image printable-ASCII scan (`[ -~]{4,}`) found **10,185** strings.
- Case-insensitive filter for `vbv`, `bitrate`, `bit_rate`, `gop` found **15** hits:
  - 12 source paths: `gop_ctrl.cxx`, `gop_ctrl.h` (×4), `gop_mng.cxx`, `gop_ctrl_mpg.h` (×2), `gop_ctrl_hevc.cxx`, `gop_ctrl_mpg.cxx`, `gop_ctrl_avc.cxx`, plus one more `gop_ctrl.h`.
  - 2 assert expressions: `(!pict.set_cmd.hasApplyUserDataGop()) && (!pict.set_cmd.hasApplyUserDataPic())` at `0x801898c8` and `0x80189b40`.
  - 1 assert expression: `m_config_param->GopDtq == id` at `0x80174c68`.
- **0** `vbv` hits and **0** `bitrate`/`bit_rate` hits.
- No `lui`/`addiu` pair anywhere in the image loads any of those three string addresses; the only pair that resolves to one of them is `lui $a0,0x8017` at `0x80043a54` + `addiu $a0,$a0,0x4c68` at `0x80043a6c`, inside function `0x800439d0` (204 B). That assert compares `lhu 4(lw($s4))` (the fetched parameter's size/type word) with `lhu 2($s0)` (the incoming message's type id), then calls `0x80006cec` with the `venc_proxy.cxx` file string `0x80174b1c` and line `0x195`. It is the generic `getParam<T>` type-id check for the `GopDtq` parameter type, not a numeric GOP setter and not a length limit.

Conclusion: no string names a VBV, bitrate or GOP-length field, and no string-indexed setter exists. `GopDtq` is the only GOP-ish field token; it names a proxy parameter **type id** in a template access assertion, and its value setter is not a distinct function reachable from that string. All setters in §3-§7 were found by vtable-slot and struct-offset analysis instead. This is the named negative the frontier asked for.

---

## 9. Assumptions and Open Boundaries

1. `[A]` The ISA of the codec CPU is not settled by this pass: four words in `0x8007ff00` and a large count of `dadd`/`daddu`/`sd`-class words across the image decode only as MIPS64. The record uses their unambiguous register effect and marks any wider conclusion open.
2. `[A]` `0x80047aa4`'s signed per-frame byte at parameter `+0x2f` is read but its producer is not traced; the rate loop's unit (bits, bytes or QP delta) is therefore open.
3. `[A]` The rate-object vtable slots `+0x24`, `+0x30` and `+0x38` are called but their implementations are not identified here; §3-§4 describe the caller/dataflow contract only.
4. `[A]` The VBV initialisers 800,000,000 and 5,400,000 and the 90,000 divisor have verified arithmetic but unverified units.
5. `[A]` The `0x80080b38` caller tables at `$s4+0x6cc+0xc*i` and `$s4+0xa98+8*i` were not decoded; only the call contract (channel slot, scale inputs) is verified.
6. `[A]` `0x8003c22c` does not bound the offset byte, so an offset that walks past ladder entry `0x40` reads the second table at `0x8019bbc4`; the shipped range of the `+5` selector byte is not established here.
7. `[A]` The bit-25 and bit-21 GOP command shapes are decoded at instruction level (§7.3), but the payload formats their vtable slots `0x74`/`0x78` accept, and the meaning of the `+0x961`/`+0x962` markers they set, are not established here.

---

## 10. Repeatability

All commands run from the repository root on macOS. `$PY` is `/Users/taylptrsn/bionz-x-research/venv/bin/python` (Capstone 5.0.7); `$IMG` is the path in §2.1.

```bash
shasum -a 256 "$IMG"                            # 18b06ba8...
stat -f '%z bytes' "$IMG"                       # 5445340 bytes
python3 -m tools.research.ghidra_mcp env --json # ghidra_home_exists false
"$PY" - <<'PY'                                  # ladder identity
from pathlib import Path
import struct
d = Path("$IMG").read_bytes(); base = 0x80000000; T = 0x8019bac0
w = lambda i: struct.unpack_from("<I", d, T + 4*i - base)[0]
assert all(w(i) == int(16 * 2**(i/6)) for i in range(0x41))
print("ladder OK", [hex(w(i)) for i in (0x1b, 0x27, 0x33, 0x3f)])
PY
```

Disassembly windows are reproducible with Capstone MIPS32LE, `detail=True`, `skipdata=True`, discarding `id == 0`, at the addresses in §3-§7.

---

## 11. Next Boundary

F01 remains `in-progress`: this pass locates the rate, VBV and GOP setters, but does not settle (a) the rate loop's units and vtable implementations, (b) the `0x2f` producer, (c) the payload formats of the bit-25/bit-21 GOP shapes, or (d) the CPU ISA question raised by the MIPS64 words. The next bounded step is to resolve the vtable slots `+0x24`/`+0x30`/`+0x38` of `0x80047a70` and the writer of parameter `+0x2f`, then re-check the four constants against a captured `enc_start_param` message. No live camera or emulator step is required for that pass.
