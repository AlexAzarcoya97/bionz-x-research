# E9279 - ILCE-6700 CP: the group-2 `TDL::TdlAif` page `0xF3A58000` - static census, one-page extent, the pair-2 alias bound and the measured next stop `0xF40A0804`

Date: 2026-11-30. **Static analysis only.** No QEMU run was made by this record: no camera,
USB, SD, host `/dev/mem` or service-mode access, no machine, runner, test or shared-document
edit, no `knowledge_map build`, no `render_research_status --write`. The measured statements
below are **re-read from recorded receipts** (`cp-run-222`, `cp-run-224`, `cp-run-240`,
`cp-run-241`, `cp-run-241c`, `cp-run-243`, `cp-run-244`), which are the property of the runs
that produced them, not of this record. The read-only Ghidra 12.1.4 CP program
(`127.0.0.1:8089`, `program=cpapp-b.bin`) was used for decompilation and disassembly only - no
rename, retype, save or re-analyze - and capstone 5.0.7 over the raw image bytes for the
encoding-level sweeps.

Labels: **[O]** observed in image bytes, a Ghidra decompile/disassembly, the machine source or a
recorded guest measurement; **[I]** inference from [O] facts; **[A]** assumption or a derived
prediction, not measured; **[U]** unknown.

**Scope.** [E9277](9277-a6700-cp-tdlaif1-block.md) §10 item 3 asks for "group 2
(`0xF3A58000`, `0xF3858000`) by the same rule (`(3,2)` predicted stop `0xF3858008`)". This
record is the census of that page in the form of [E9264](9264-a6700-cp-f3a2e800-block.md) §4 and
E9277 §3-§5: the open path, every access with offset/width/constant, which reads are branched
on or polled, the sub-page structure and extent, the pair-2 alias handling, the contract as it
now stands in the working tree, and the expected next stop with its measured evidence.

**Result.**

* `0xF3A58000` is the **group-2 `TDL::TdlAif` AIF register page** (CAMTDL2), opened by the same
  `FUN_00540130` as groups 0/1: Ghidra's `FUN_0076dbfa` (the `CamTdl` unit-0 constructor) calls
  `FUN_00540130(0x19c9950, 2, 0xf3a58000)`, and capstone shows the base built by
  `add.w r2, r5, #0x2a000` (`0xB928A8`, `r5 = 0xF3A2E000`) [O]. The page is not a literal: no
  word in the image equals `0xF3A58000` [O].
* The **measured** census is exactly the four open words of groups 0/1 with the same values and
  PCs - `+0x804 = 0x440` (write, `0x0054017C`), `+0x808` (read `0`, `0x0054019E`), `+0x818 = 1`
  (write, `0x005401C0`), `+0x828 = 1` (write, `0x005401C4`) - followed by the group-2 AIC
  registration read of **`0xF3858008`** (value `0`, PC `0x00B44894`) [O `cp-run-222`,
  `cp-run-224`]. The mode word is `0x440` because `idx = 2 < 3` [O].
* The **static** census is the group-0 census of E9264 §4: 25 distinct 4-byte control words in
  `+0x800..+0x874`, plus the read-only descriptor words `+0x200 + 0x80p + {0x00,0x04,0x10,0x24,
  0x2C}`, p = 0..3, that only the `CamCore: AIF dump` block reads [O]. Maximum offset `+0x874`
  (write) and `+0x3AC` (read); nothing in `+0x000..+0x1FF`, nothing above `+0x900`, no 1/2-byte
  access anywhere [O].
* **No page word is polled, and no *boot-path* read is branched on.** One refinement of E9264
  §4.6 / E9277 §3.4: the AIF dump does branch on a page word - `cbz` on the block word
  `+0x204/+0x284/+0x304/+0x384` at `0x25E78C/0x25E7C0/0x25E800/0x25E840` (group-2 section)
  decides only whether that descriptor block is printed. It is a debug gate, not a status or
  liveness decision, and it is not on the boot path (§3.4).
* **Extent: exactly one 4 KiB page** `0xF3A58000` [O static, A for the storage model]. The page
  is `0x2A000` above group 0 and `0x29000` above group 1; its AIC port page `0xF3858000` is a
  different page, `0x200000` below it [O].
* **Expected and measured end state** of the page after the group-2 open:
  `+0x804 = 0x440`, `+0x808 = 0`, `+0x818 = 1`, `+0x828 = 1`, everything else 0 - measured in
  `cp-run-243`'s `aif2-view.bin` (SHA-256 `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8`),
  whose only non-zero words are
  `+0x08 = 0x1111`, `+0x804 = 0x440`, `+0x818 = 1`, `+0x828 = 1` [O].
* **Contract [A], unchanged mechanism:** no new property. The page is `N = 3` of the counted
  `cp-tdlaif-ports` that E9277 §6 proposes and that the working tree already implements
  (`cp_tdlaif_ports_bases = {0xF3A2E000, 0xF3A2F000, 0xF3A58000}`). The alias finding is
  respected: when `cp-camtdl-ports >= 3`, `0xF3858000` is a `cp_alias_regs` alias of the one
  storage at `0xF3A58000`, matched by group index and never a second storage; the dual-role
  pages `0xF40A0000`/`0xF3C80000` stay plain single pages of `cp-camtdl-ports` 4/5 [O working
  tree, A for the model choice]. The pair-2 alias is **measured** byte-identical
  (`aif2-view.bin` = `aic2-view.bin`, same SHA-256) in `cp-run-243` [O].
* **Measured next fail-closed stop with `cp-tdlaif-ports=3 cp-camtdl-ports=3`:** the write of
  **`0xF40A0804 = 0x00000660`, PC `0x0054017C`** (`cp-run-244`, the single `UNMAPPED` line) -
  the group-3 AIF page, which is the dual-role `G3_TDL` port page and is therefore the
  `cp-camtdl-ports` N=4 frontier, not an AIF-only page [O].

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (re-verified by the scanner) |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (read only) | working-tree copy, uncommitted, SHA-256 `0152a354678db294d1e5cf3597f904eba1fdedab39633006f8efcf45e12d6855`; contains `cp-tdlaif-ports` (`CP_TDLAIF_PORTS_PAGES 3`, `cp_tdlaif_ports_bases`, lines 414-424) and the index-matched pair aliases (lines 2721-2765) |
| `tools/research/a6700_cp_run.py` (read only) | working-tree copy, SHA-256 `1325bba660040339a05595cf1fcb705756683d812eba36ac9a5bb2513e9369ee`; `--cp-tdlaif-ports N` for `N` in 0..3 (lines 298-325, 542-559) |
| Ghidra 12.1.4, `cpapp-b.bin` (read only) | `force_decompile 0x540130` (`FUN_00540130`) and `0xb92880` (folded into `FUN_0076dbfa`); `disassemble_bytes 0x540130/0x540220/0xb92880/0x25e760/0x25e83c`; `read_memory` of the port table and the label strings; `get_functions 0x25e782` -> contained in `FUN_007654e4` |
| Port table / name table | `0x010E391C + 12*port` (words `base`, `sec`; byte `+9` = 4-bit field) and `0x010E50D4 + 4*port` (name pointer), read by the scanner; `artifacts/a6700-boot/analysis/cp-aif-port/port-table.txt` agrees |
| Disassembler | capstone 5.0.7 (`$HOME/qemu-a6700-build/venv`); the E9264/E9277 helper `artifacts/a6700-boot/analysis/cp-stream-link/dump.py` and the new scanner below |
| Static check (new, git-ignored) | `artifacts/a6700-boot/analysis/cp-tdlaif2/scan.py` (`bases`, `open`, `case2`, `dump`, `ports`, `sweep`, `verify`); output in §9 |
| Measured receipts re-read | `cp-run-222-camtdl0-port-diag`, `cp-run-224-camtdl-ports-n5-diag`, `cp-run-240-tdlaif-n2`, `cp-run-241-tdlaif-n2-diag`, `cp-run-241c-tdlaif-n2-diag-camtdl2`, `cp-run-243-tdlaif-n3-diag` (page dumps), `cp-run-244-tdlaif-n3` (fail-closed) |
| Address conversion | `tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra --value <va>` |

**Address convention.** Flat ARM32 image. Ghidra address = guest VA; **file offset = VA -
`0x108000`** (kind `flat`, Ghidra image base `0x108000`, per
`tools/research/a6700_address_map.py`). Checked with the authority script in §9:
`0x54017C -> 0x43817C`, `0x540130 -> 0x438130`, `0xB928A8 -> 0xA8A8A8`,
`0x25E782 -> 0x156782`. Every address below is a runtime VA usable unchanged against the guest.
The group objects are `.bss` (`0x019C9558 + idx*0x1FC`); group 2 is `0x019C9950` [O].

## 2. The open path for group 2 (`FUN_00540130`, idx 2)

Caller and base [O, Ghidra decompile of `FUN_0076dbfa` + capstone]:

```
FUN_0076dbfa (= 0xB92880 open loop; the five calls are in the `param_3 == 0` branch):
  FUN_00540130(0x19c9558, 0, 0xf3a2e000)
  FUN_00540130(0x19c9754, 1, 0xf3a2f000)
  FUN_00540130(0x19c9950, 2, 0xf3a58000)   <- group 2
  FUN_00540130(0x19c9b4c, 3, 0xf40a0000)
  FUN_00540130(0x19c9d48, 4, 0xf3c80000)
capstone: 0xB92884 movw r5,#0xe000 / 0xB9288C movt r5,#0xf3a2   ; r5 = 0xF3A2E000
          0xB928A4 add.w r0,r4,#0x3f8                            ; obj = 0x019C9558+0x3F8 = 0x019C9950
          0xB928A8 add.w r2,r5,#0x2a000                          ; r2 = 0xF3A58000
          0xB928AC movs r1,#2
          0xB928AE bl 0x00540130
```

`FUN_00540130` has exactly one caller (`FUN_0076dbfa`, `caller_count = 1`) [O Ghidra], and the
whole group family is reached without one absolute address except `0xF3A2E000` itself [O].

The open for `idx = 2`, Ghidra and capstone agreeing line for line:

| PC | Instruction | Effect for group 2 |
| --- | --- | --- |
| `0x540140` | `strd r2, r1, [r4, #0x1dc]` | `obj+0x1DC = 0xF3A58000`, `obj+0x1E0 = 2` |
| `0x540148` | `str.w r0, [r4, #0x1e8]` | `obj+0x1E8 = 0` (cleared before the mode select) |
| `0x54014C..0x540156` | `bcs` (idx >= 3) / `mov.w r0,#0x440` / `str [r4,#0x1e8]` / `b 0x54017c` | `idx = 2 < 3`: mode `0x440` |
| `0x54017C` | `str.w r0, [r2, #0x804]` | **`+0x804 = 0x00000440`** (measured) |
| `0x54019A` | `strb.w r0, [r4, #0x1d9]` | object flag, not a page word |
| `0x54019E` | `ldr.w r0, [r2, #0x808]` | **read `+0x808`** (value 0); `0x5401A6` stores `+0x808 &= ~1` |
| `0x5401AA..0x5401B6` | `ldr r0,[r4,#0x1dc]; ldr r1,[r0,#0x808]; bic #0x10; str` | same word, bit 4 cleared, base reloaded from `obj+0x1DC` |
| `0x5401BC..0x5401C0` | `ldr r0,[r4,#0x1dc]; str.w r1,[r0,#0x818]` (`r1 = 1`) | **`+0x818 = 1`** |
| `0x5401C4` | `str.w r1, [r0, #0x828]` | **`+0x828 = 1`** |
| `0x5401D4..0x5401DC` | `ldr r0,[r4,#0x1e0]; cmp #4; bhi; tbb [pc,r0]` | dispatch on `idx = 2` (TBB; E9272 §2.1 resolved the scaling) |
| `0x54022E..0x540252` | case-2 body (§2.1) | ports `0x1C`, `0x1D`, `0x0E`, `0x0F` |

### 2.1 The case-2 registration body

Ghidra's switch block and capstone agree; every registration goes through
`0xB930A4(client, id, 1)` and the body ends with the shared tail call [O]:

```
0x54022E  mov  r0, r8        ; &obj+0x18 (first port client)
0x540230  movs r1, #0x1c
0x540232  movs r2, #1
0x540234  bl   0x00b930a4    ; port 0x1C
0x540238  mov  r0, r6        ; &obj+0x24
0x54023A  movs r1, #0x1d
0x54023C  movs r2, #1
0x54023E  bl   0x00b930a4    ; port 0x1D
0x540242  mov  r0, r10       ; &obj+0x30
0x540244  movs r1, #0x0e
0x540246  movs r2, #1
0x540248  bl   0x00b930a4    ; port 0x0E
0x54024C  mov  r0, r9        ; &obj+0x3c
0x54024E  movs r1, #0x0f
0x540250  movs r2, #1
0x540252  b    0x005402a6    ; tail: bl 0x00b930a4 with r1 = 0x0F, then *param_1 = &obj+0x18
```

`0xB930A4` stores the client record and tail-calls `0xB45542 -> 0xB4486E`, the AIC 4-bit-field
RMW of `port_base + 0x08` (E9268 §3.2, E9272 §2.2) [O]. The four rows of the port table for
this group, read from `0x010E391C` and `0x010E50D4` by `scan.py ports` [O]:

| Port | Name | Base | Secondary (`sec`) | Field (shift) | cfg byte |
| ---: | --- | --- | --- | ---: | ---: |
| `0x1C` (28) | `PBL_AIC_PORT_G1_CAMTDL2_R0` | `0xF3858000` | `0xF3858200` | 0 (0) | 0 |
| `0x1D` (29) | `PBL_AIC_PORT_G1_CAMTDL2_R1` | `0xF3858000` | `0xF3858280` | 1 (4) | 0 |
| `0x0E` (14) | `PBL_AIC_PORT_G0_CAMTDL2_W0` | `0xF3858000` | `0xF3858300` | 2 (8) | 1 |
| `0x0F` (15) | `PBL_AIC_PORT_G0_CAMTDL2_W1` | `0xF3858000` | `0xF3858380` | 3 (12) | 1 |

So the four registrations set four disjoint 4-bit fields of one word, and the composed end state
of `0xF3858008` is `0x00001111` [O computed by `scan.py verify`; `0x1111` measured in
`cp-run-243`'s `aic2-view.bin`]. The first of the four RMWs reads `0xF3858008` at `0xB44894`
(value 0) - that is the group-2 AIC frontier, which is *not* this page (§7).

## 3. Access census of `0xF3A58000`

### 3.1 Measured

Every recorded access to the page, all 4-byte, all in page `0xF3A58000` [O]:

| Address | Off | Width | Dir | Constant | PC | Path |
| --- | --- | ---: | --- | --- | --- | --- |
| `0xF3A58804` | `+0x804` | 4 | write | `0x00000440` | `0x0054017C` | `FUN_00540130` (open) |
| `0xF3A58808` | `+0x808` | 4 | read | `0x00000000` | `0x0054019E` | open, RMW half |
| `0xF3A58818` | `+0x818` | 4 | write | `0x00000001` | `0x005401C0` | open |
| `0xF3A58828` | `+0x828` | 4 | write | `0x00000001` | `0x005401C4` | open |

Receipt lines [O]:

```
# cp-run-222-camtdl0-port-diag/stderr.log (cp-tdlaif-window on, cp-camtdl0-port-window on)
a6700-cp: UNMAPPED write addr=0xf3a58804 size=4 val=0x440 pc=0x0054017c
a6700-cp: UNMAPPED read  addr=0xf3a58808 size=4 val=0x0   pc=0x0054019e
a6700-cp: UNMAPPED write addr=0xf3a58818 size=4 val=0x1   pc=0x005401c0
a6700-cp: UNMAPPED write addr=0xf3a58828 size=4 val=0x1   pc=0x005401c4
a6700-cp: UNMAPPED read  addr=0xf3858008 size=4 val=0x0   pc=0x00b44894

# cp-run-224-camtdl-ports-n5-diag/stderr.log (cp-camtdl-ports=5; the cp-tdlaif-window
#   boolean still maps group 0, groups 1 and 2 are unmapped)
a6700-cp: UNMAPPED write addr=0xf3a58804 size=4 val=0x440 pc=0x0054017c
a6700-cp: UNMAPPED read  addr=0xf3a58808 size=4 val=0x0   pc=0x0054019e
a6700-cp: UNMAPPED write addr=0xf3a58818 size=4 val=0x1   pc=0x005401c0
a6700-cp: UNMAPPED write addr=0xf3a58828 size=4 val=0x1   pc=0x005401c4
```

Both lists are **distinct-address** lists (machine header: the first 64 distinct addresses are
logged once), so the second `+0x808` RMW half (`0x5401AE/0x5401B6`) and the `0x1111` composition
of `0xF3858008` are in the code and not in the list [O source, I reading]. The page's
**measured state** after the open is in `cp-run-243`'s page dump (below), which is the stronger
receipt.

### 3.2 The page dump (`cp-run-243`, `--dump-mem 0xf3a58000:0x1000`)

`aif2-view.bin` (4096 B, SHA-256
`4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8`) has exactly four non-zero
words, and `aic2-view.bin` (the AIC view `0xF3858000`) is **byte-identical** to it [O]:

| Off | Value | Written by |
| --- | --- | --- |
| `+0x08` | `0x00001111` | the four AIC registrations (`0xB44894/9C`) through the alias view |
| `+0x804` | `0x00000440` | the open (`0x54017C`) |
| `+0x818` | `0x00000001` | the open (`0x5401C0`) |
| `+0x828` | `0x00000001` | the open (`0x5401C4`) |

Every other word is 0, including `+0x808` (the two `bic`s stored back 0), the whole descriptor
region `+0x200..+0x3AC`, and `+0x800` (so `SetParamAif` did not run in that window) [O dump].
The same end state holds for pairs 0 and 1 in the same run (`aif0-view.bin`, `aif1-view.bin`,
all three pairs sharing one SHA-256) [O].

### 3.3 Static (the whole page)

The open writes/reads only `+0x804/+0x808/+0x818/+0x828` (§2) [O]. The object-driven family
methods of E9264 §4.3/§4.4 run on the same page through `obj+0x1DC` (group-2 object
`0x019C9950`) and use the same offsets as groups 0/1 [O code, U reach]:

| Offset | Access | Function | Reached |
| --- | --- | --- | --- |
| `+0x800` | write `{0,0,1,1,2}[idx] = 1` for idx 2 | `SetParamAif` `0x5403DE` (table `0x00CCD280`) | [U]; measured 0 in `cp-run-243` |
| `+0x808` | RMW `bic 1`, `bic 0x10` (open/stop); `orr 1`, `orr 0x10` (release) | `0x54019E/0x5401AE`, `0xB92AA8`, `0xB92B86`, `0xB92C0C` | open measured, rest [U] |
| `+0x810`, `+0x820` | write `1` (start) or `0` (stop) | `0xB92AEC`, `0xB92B86` | [U] |
| `+0x814`, `+0x824` | write `0` then `1` (pulse) | `0xB92AA8`, `0xB92B86`, `0xB92C0C` | [U] |
| `+0x818`, `+0x828` | write `mode^1` / `0` / `1` | `0xB92AA8`, `0xB92B86`, `0xB92C0C` | open measured, rest [U] |
| `+0x830..+0x83C`, `+0x844..+0x84C`, `+0x874` | write (input window, 8-byte units) | `0xB92E86` (`0xB92F46..0xB92F62`) | [U] |
| `+0x854..+0x870` | write (output window) | `0xB92F6A` (`0xB9303E..0xB9305E`) | [U] |

The family methods are gated by `obj+0x1D8/+0x1D9/+0x1E4` and by `client+9` (E9268 §3.4,
E9264 §4.3); none is reached in the measured window, and the `cp-run-243` dump shows none of
their words changed [O dump, U reach].

### 3.4 The CAMTDL2 descriptor dump (read only, `0x25E782..0x25E87C`)

The dump is the `CamCore: AIF dump` block inside `FUN_007654e4` (entry `0x007654E4`, body
`0x0025DB90..0x007654F3`, single caller `FUN_0076270A`) [O Ghidra]. The group-2 section loads
`r4 = 0xF3A58200` (`movw #0x8200` / `movt #0xf3a5` at `0x25E782/0x25E786`) and then reads, all
word loads (`scan.py dump`) [O]:

| Offsets read (page-relative) | Block | Label (`r1`) |
| --- | --- | --- |
| `+0x200`, `+0x204`, `+0x210`, `+0x224`, `+0x22C` | block 0 `AifR0` | `CAMTDL2 AifR0` (`0x00F36BA4`) |
| `+0x280`, `+0x284`, `+0x290`, `+0x2A4`, `+0x2AC` | block 1 `AifR1` | `CAMTDL2 AifR1` (`0x00F36BB2`) |
| `+0x300`, `+0x304`, `+0x310`, `+0x324`, `+0x32C` | block 2 `AifW0` | `CAMTDL2 AifW0` (`0x00F36BC0`) |
| `+0x380`, `+0x384`, `+0x390`, `+0x3A4`, `+0x3AC` | block 3 `AifW1` | `CAMTDL2 AifW1` (`0x00F36BCE`) |

The format string is `CamCore: %s en:%d,dst:%03x,run:%d,cuAdrs:%08x,size:%04x,loop:%04x`
(`0x00F36D36`); each block's fields are `en`/`dst` in `+0x00`, `run` bit 31 of `+0x04`,
`cuAdrs` in `+0x10`, `size` in `+0x24`, `loop` in `+0x2C` [O offsets/string, I names - as
E9264 §4.5]. The maximum read is `+0x3AC`; the read width is 4 bytes throughout [O].

**One correction to E9264 §4.6 / E9277 §3.4.** Each block is guarded by a `cbz` on the block's
`+0x04` word *before* the loads: `0x25E78A ldr r0,[r4,#4]; 0x25E78C cbz r0,0x25E7BC` (block 0),
`0x25E7FC/0x25E800/0x25E83C` for blocks 1..3, and the same pattern exists in the group-0
(`0x25E596/0x25E598`) and group-1 (`0x25E690/0x25E692`) sections [O]. So a page word *is*
branched on - by the debug dump, to decide whether to print a block. It changes no boot
decision (the dump is not on the measured path, the branch is a single test with no loop, and a
zero read prints nothing rather than spinning), but the flat statement "no branch consumes a
value read from the page" does not hold for the dump; it holds for `FUN_00540130` and the
mode/start/stop family, which is what the model needs [O branch shape, I consequence].

### 3.5 Reads that are polled

**None.** No load of this page is followed by a branch back to itself: the open and the family
methods only `bic`/`orr` `+0x808` and store it back, and the dump's `cbz` tests are forward
single tests. Plain storage therefore cannot hang the boot on a page word [O control flow].

### 3.6 Absolute-address and encoding sweeps

* `movt 0xf3a5` (halfword-level) finds two sites: `0x25E782/0x25E786` -> `0xF3A58200` (this
  page's dump block) and `0x7948E4/0x7948E8` -> `0xF3A50700`, a **different** page
  (`0xF3A50000`) whose `+0xC8..+0xEC` words the helper `0x7948C8` uses - the same helper also
  builds `0xF3850700` and `0xF3950700` for its other two arguments (E9264 §4.7) [O].
* No word in the image equals `0xF3A58000` (`scan.py sweep`, 0 hits) and no word equals the
  group object `0x019C9950` (0 hits): the page base and the object are arithmetic
  (`add.w r2, r5, #0x2a000`, object stride `0x1FC`), never literal [O]. `get_xrefs_to` of the
  base is 0 [O Ghidra, as E9268 §4 for the family].
* No `movw/movt` pair builds `0xF3A58000` or `0xF3858000` (0 pairs each); the only pair that
  builds this page is the dump's `0xF3A58200` (1 pair, `0x25E782/0x25E786`) [O].
* `movt 0xf385` finds 17 raw sites, all in `0xF3850xxx` (`0x794668..0x7948D0`), **none in
  `0xF3858xxx`** [O].
* `literal words == 0xF3858000` finds exactly the four port-table entries (`0x010E39C4`,
  `0x010E39D0`, `0x010E3A6C`, `0x010E3A78`) - ports 14, 15, 28, 29 - and nothing else [O].
* The encoding-level immediate sweep for `+0x800..+0x87F` over `0x53F000..0x541000` and
  `0xB92500..0xB93200` (`cp-f3a2/scan.py imm`) reports only the shared open/family call sites of
  §3.3 (`0x54017C`, `0x54019E/AE`, `0x5401C0/C4`, `0x5403DE`, `0xB92xxx`), i.e. the group-2
  page adds **no** code site beyond the group-0/1 census; there is no 1/2-byte access and
  nothing in `+0x000..+0x1FF` [O].
* No other region of the working-tree machine overlaps this page: `cp-aif-family`'s nine bases
  (`0xF3C11000`, `0xF3822000`, `0xF3922000`, `0xF3C22000`, `0xF3832000`, `0xF3932000`,
  `0xF3C32000`, `0xF3580000`, `0xF3582000`) contain neither `0xF3A58000` nor `0xF3858000` [O].

## 4. Sub-page structure and extent

| Range | Access | Reading |
| --- | --- | --- |
| `+0x000..+0x1FF` | none in the CP image | the port words of this group live on the other view `0xF3858000` (§5); the AIF view never touches them [O] |
| `+0x200 + 0x80p`, p = 0..3 | read only, dump `0x25E782` | four AIF descriptor blocks `AifR0/R1/W0/W1`, words `+0x00/+0x04/+0x10/+0x24/+0x2C` of each [O offsets, I grouping] |
| `+0x800` | write (SetParamAif) | TDL unit index of the group (`1` for idx 2) [U reach] |
| `+0x804` | write `0x440` | mode/size word of the group (measured) |
| `+0x808` | RMW only | two status/ack bits, bit 0 and bit 4 (the two channels) [O pattern] |
| `+0x810/+0x814/+0x818` | write | channel A triple: pulse, pulse, level enable [O] |
| `+0x820/+0x824/+0x828` | write | channel B triple, identical shape [O] |
| `+0x830..+0x83C`, `+0x844..+0x84C`, `+0x874` | write | input window words in 8-byte units [U reach] |
| `+0x854..+0x870` | write | output window words [U reach] |
| `+0x840`, `+0x850`, `+0x880..+0xFFF` | none | no access anywhere in the image [O] |

* **Measured extent:** four control words, maximum offset `+0x828` -> page 0 only [O].
* **Measured state extent:** the `cp-run-243` dump shows the page's only non-zero words at
  `+0x08` (alias view), `+0x804`, `+0x818`, `+0x828` [O].
* **Static extent:** one 4 KiB page, maximum write offset `+0x874`, maximum read offset `+0x3AC`;
  nothing above `+0x900` [O].
* **Smallest safe page set for the boot path:** exactly `0xF3A58000` [A]. A second page is not
  reached: the same open's next access is the AIC read of `0xF3858008`, and after that access
  the firmware moves to `0xF40A0804` (§7).
* The page does not overlap `0xF3A2E000`/`0xF3A2F000` (they are `0x2A000`/`0x29000` below) and
  is not contiguous with them, so a "group family window" would cover unrelated space; the
  contract maps the page, not a span [O geometry].

## 5. Pair 2 and the alias rule

### 5.1 The image's evidence for one register file [O]

1. **Same aperture delta.** `0xF3A58000 - 0xF3858000 = 0x200000`, the same delta as pairs 0 and
   1 (`0xF3A2E000 - 0xF382E000`, `0xF3A2F000 - 0xF382F000`). The constructor builds the AIF
   bases by `add.w` on `0xF3A2E000` and never adds `0x200000` to a port base [O].
2. **Same descriptor column.** The dump reads `0xF3A58200 + {0x00,0x04,...,0xAC}` etc., i.e.
   `page + 0x200 + 0x80p` (§3.4); the port table's `sec` for the same four ports is
   `0xF3858200/0xF3858280/0xF3858300/0xF3858380`, the same four offsets on the AIC page [O].
   The one family counterexample (group 4's packed dump blocks vs its fixed `sec` slots,
   E9268 §5.1 point 4) does not apply to pairs 0..2 [O].
3. **Disjoint offset sets.** The AIF view uses `+0x800..+0x874` (control) and `+0x200..+0x3AC`
   (descriptors); the AIC view uses `+0x00..+0x18` (primary fields) and
   `+0x200..+0x3EC` (secondaries). Only the descriptor blocks coincide, which is exactly the
   column the port table names `sec` [O].
4. **No cross-view decision.** No code reads one view and compares it with the other; the only
   cross-view consumer is the debug dump, whose output no boot decision consumes [O].
5. **Measured identity.** In `cp-run-243` the two dumps are byte-identical
   (`aif2-view.bin` = `aic2-view.bin`, SHA-256 `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8`),
   and `+0x08 = 0x1111` appears
   in the AIF view although only the AIC view was written by the guest [O].

The hardware decode behind that identity stays **[U]** (E9268 §5.2, E9272 §2.3): the image
proves the offsets and the descriptor identity, not the flip-flops.

### 5.2 The rule as implemented [A]

The working tree generalises E9277 §5's rule from pair 0 to pairs 0..2 by **group index**, not by
page arithmetic (`sony-a6700-cp.c` lines 396-405, 2721-2765) [O code]:

* `cp_tdlaif_ports_bases = {0xF3A2E000, 0xF3A2F000, 0xF3A58000}`;
  `cp_camtdl_ports_bases[0..2] = {0xF382E000, 0xF382F000, 0xF3858000}`; pair `i` is
  `(AIF[i], AIC[i])`.
* For `i` in 0..2: the AIF page exists iff `i < cp-tdlaif-ports`; the AIC page is created iff
  `i < cp-camtdl-ports`, and if `aif_mr[i]` exists it is a `cp_alias_regs` alias of that one
  storage (one storage at the AIF base, two views) instead of a second `cp_create_regs` region.
* Groups 3 and 4 (`0xF40A0000`, `0xF3C80000`) are dual-role pages: they hold the AIC ports and
  the AIF control words in **one** page at **one** address (E9268 §5.2), so they stay single
  plain pages of `cp-camtdl-ports` 4/5 and take no alias [O offsets].

So group 2 needs no new mechanism: its contract is `N = 3` of the counted property plus the
existing pair rule. If a later change ever wanted only one view of a pair, the other view must
stay **unmapped** (fail-closed), never a second independent storage - that is the E9272 §2.3 /
E9277 §5 bound, and the group-2 pair is the third instance of it [A].

## 6. Contract

### 6.1 What it is

* One `uint32` machine property `cp-tdlaif-ports` (0..3, default 0), refused above
  `CP_TDLAIF_PORTS_PAGES = 3`; one runner flag `--cp-tdlaif-ports N` emitted only for `N > 0`
  after `--cp-camtdl-window` and before `--cp-camtdl-ports`; recorded as `cp_tdlaif_ports` in
  `summary.json`; the default command stays byte-identical. This supersedes the boolean
  `cp-tdlaif-window` of E9265 as E9277 §6 proposed; the boolean is no longer a property [O
  working tree lines 3069-3088, 3317-3320; runner lines 298-325, 542-559].
* `N = 3` adds exactly the one 4 KiB page `0xF3A58000` as plain storage: word-addressable, reset
  0, writes read back, no exception word, no side effect, no 0x10000 window and no
  "group family" span [A].
* **No exception word on this page.** The reached words are programming/ack words that the
  guest only ever composes itself; no read of them steers the boot (§3.5) [O].
* **Explicitly not modelled** [A]: no hardware status (`+0x808` bits and the `+0x810..+0x828`
  triples stay as written), no descriptor producer (the `+0x200..+0x3AC` words are 0 until a
  guest write through the AIC `sec` view), no transfer (`+0x800`, `+0x804`, `+0x830..+0x874`
  are programming words; no AIF/DMA engine starts or completes), no interrupt, no clock, no
  alias claim beyond §5 (one storage per pair is the model; the hardware decode is [U]), and no
  dual-role page here (`0xF40A0000`/`0xF3C80000` remain `cp-camtdl-ports` 4/5).
* The contract comment cites this record (§2 open path, §3.1/§3.2 measured words and dump, §4
  extent, §5 pair rule) plus E9264, E9268, E9272 and E9277 [O comment text lines 350-424].

### 6.2 Acceptance checks - now measured by the parent change

All four checks below were run and are receipts, not claims of this record [O re-read]:

1. **Control** `(2,2)` = `cp-run-241c-tdlaif-n2-diag-camtdl2`: first `UNMAPPED` line is the
   write of `0xF3A58804` (`0x440`, PC `0x0054017C`), and `cp-run-241-tdlaif-n2-diag` `(2,1)`
   shows the measured predecessor order `0xF382F008` -> `0xF3A58804`.
2. **`(3,3)` fail-closed** = `cp-run-244-tdlaif-n3`: exactly one `UNMAPPED` line, the write of
   `0xF40A0804` (`0x660`, PC `0x0054017C`); no `0xF3A588xx` and no `0xF38580xx` line remains.
3. **Page dumps** = `cp-run-243-tdlaif-n3-diag` with `--mmio-stop off` and six 4 KiB dumps:
   `aif0-view 0xF3A2E000`, `aif1-view 0xF3A2F000`, `aif2-view 0xF3A58000`,
   `aic0-view 0xF382E000`, `aic1-view 0xF382F000`, `aic2-view 0xF3858000`. Each AIF dump is
   byte-identical to its AIC dump, and the only non-zero words are
   `+0x08 = 0x1111`, `+0x804 = 0x440`, `+0x818 = 1`, `+0x828 = 1` - exactly the predicted end
   state, and `+0x800`/`+0x810`/`+0x814`/`+0x820`/`+0x824`/`+0x830..+0x874` are 0, i.e. no
   unlogged writer exists in that window.
4. **Boottime** `cp-run-243` vs `cp-run-212`: the 96 `boottime` strings are identical as a
   multiset; the only diff is the relative order of the two `Exception detected from other
   core` lines (0/1), which is a debug-print interleave, not a content change [O diff].

## 7. Expected next stop

The fail-closed stop follows the measured access order, with each step answered by the pages it
needs [O order from `cp-run-222`/`cp-run-243`, A for each unrun combination]:

| `cp-tdlaif-ports` | `cp-camtdl-ports` | First unmapped access | PC | Basis |
| ---: | ---: | --- | --- | --- |
| 0 | 0 | write `0xF3A2E804` = `0x440` | `0x0054017C` | cp-run-192 (diagnostic list) |
| 1 | 0 | read `0xF382E008` = 0 | `0x00B44894` | cp-run-210 (fail-closed) |
| 1 | 1 | write `0xF3A2F804` = `0x440` | `0x0054017C` | cp-run-223 (fail-closed) |
| 2 | 1 | read `0xF382F008` = 0 | `0x00B44894` | cp-run-240 (fail-closed) |
| 2 | 2 | write `0xF3A58804` = `0x440` | `0x0054017C` | cp-run-241c (diagnostic list) |
| **3** | **2** | **read `0xF3858008` = 0** | **`0x00B44894`** | **[A]** - the group-2 AIC word; the AIF page alone does not answer it |
| **3** | **3** | **write `0xF40A0804` = `0x660`** | **`0x0054017C`** | **cp-run-244 (measured)** |
| 3 | 4 | write `0xF3C80804` = `0x19E` | `0x0054017C` | [A] from the measured order of cp-run-243's list |
| 3 | 5 | write `0xF3410158` = 1 | `0x0076CA86` | [A] (E9268 §8 / E9269 §4) |

Reasoning for the bold rows: the group-2 open is the measured `0x54017C..0x5401C4` AIF block
(§2), then the case-2 registrations, whose first RMW reads `0xF3858008` at `0xB44894` (§2.1).
With the AIF page mapped and `cp-camtdl-ports = 3` that word is answered too, so the next
access is the group-3 open on `0xF40A0000` - the dual-role `G3_TDL` page, which is
`cp-camtdl-ports` N=4, not an AIF-only page. `cp-run-244` measured exactly that write.

Consequence for staging: the group-2 page's first touch is measured only in a **diagnostic**
list (`cp-run-241c`, `(2,2)`); there is no fail-closed receipt for `(2,2)` or `(3,2)`, so the
page's stop move is `[A]` at `(3,2)` and the measured fail-closed step is `(3,3)`. From here on
no independent AIF page remains: the next two AIF groups are the dual-role pages
`0xF40A0000`/`0xF3C80000`, so every later increment is a `cp-camtdl-ports` increment and must be
decided once, with an AIC census (E9268 §5.2/§8) - the note E9268 §8 left for this point.

## 8. Open questions

1. **Hardware alias of pair 2** [U]. §5 chooses one storage per pair; the image proves the
   offsets, the `sec` identity and (measured) the model's identity, not the flip-flops.
2. **The mode word `0x440`** is the same as groups 0/1 [O]; its bit meaning and the units of the
   size limit (`2 * obj+0x1E8` in the window validation, E9264 §4.4) remain [U].
3. **When the family methods run** (`0xB92AA8`, `0xB92AEC`, `0xB92B86`, `0xB92C0C`) [U reach].
   Their `+0x810..+0x828` writes are static-only; `cp-run-243`'s dump confirms none of them ran
   in that window.
4. **Whether `SetParamAif` runs later for group 2** [U]: `+0x800` is 0 in the dump. The unit
   index would be `{0,0,1,1,2}[2] = 1`.
5. **The `cbz`-on-`+0x204` dump gate** (§3.4) is a branch on a page word that E9264 §4.6 and
   E9277 §3.4 did not list. Its only effect is that a page whose descriptor words are 0 prints
   no block lines; whether the hardware sets `+0x204` outside the guest's AIC `sec` writes is
   [U] (E9264 §9.6's producer question).
6. **Descriptor identity for pair 2** is [I] by the same argument as pairs 0/1 and [O] for the
   model (the alias makes the two views one storage); no receipt shows a guest reading
   `0xF3A58xxx` after writing the `0xF3858xxx` `sec` word, because neither path runs in the
   window [U reach].
7. **Ghidra variant**: `FUN_00540130` decompiles under the loader's guessed `v7` variant
   (`variant_ambiguous = true`); the register, offset and width of every access used here agree
   with capstone, and the Thumb-2 encodings do not differ across the candidate variants [I].
8. **No fail-closed receipt at `(2,2)` or `(3,2)`**: the page's first touch is measured only in
   `cp-run-241c`'s diagnostic list, and `cp-run-244` (`(3,3)`) measures the later step. A `(2,2)`
   or `(3,2)` fail-closed run would prove the `0xF3A58804`/`0xF3858008` stops directly.

## 9. Receipts and commands

```sh
# image, sources and conversion (read-only)
shasum -a 256 artifacts/a6700-boot/cp-fw/cpapp-b.bin
# 61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700-cp.c tools/research/a6700_cp_run.py
# 0152a354... / 1325bba6...
P=$HOME/qemu-a6700-build/venv/bin/python
$P -m tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra --value 0x54017c
# cpapp-b.bin: ghidra 0x54017c -> file-offset 0x43817c
$P -m tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra --value 0xb928a8
# cpapp-b.bin: ghidra 0xb928a8 -> file-offset 0xa8a8a8
$P -m tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra --value 0x25e782
# cpapp-b.bin: ghidra 0x25e782 -> file-offset 0x156782

# the measured group-2 lines (distinct-address lists)
grep -a -Ei 'f3a58|f3858' artifacts/a6700-boot/cp-run-222-camtdl0-port-diag/stderr.log
grep -a -Ei 'f3a58|f3858' artifacts/a6700-boot/cp-run-224-camtdl-ports-n5-diag/stderr.log
grep -a UNMAPPED artifacts/a6700-boot/cp-run-244-tdlaif-n3/stderr.log | grep -v GICDBG
# a6700-cp: UNMAPPED write addr=0xf40a0804 size=4 val=0x660 pc=0x0054017c

# the page dump and the pair identity (cp-run-243)
$P - <<'EOF'
from pathlib import Path
import hashlib
b = Path("artifacts/a6700-boot/cp-run-243-tdlaif-n3-diag")
def words(p):
    d = p.read_bytes()
    return [int.from_bytes(d[i:i+4], "little") for i in range(0, len(d), 4)]
w = words(b/"aif2-view.bin")
print({hex(4*i): hex(v) for i, v in enumerate(w) if v})
for i in range(3):
    a = (b/f"aif{i}-view.bin").read_bytes()
    c = (b/f"aic{i}-view.bin").read_bytes()
    print(i, len(a), a == c, hashlib.sha256(a).hexdigest())
EOF
# {'0x8': '0x1111', '0x804': '0x440', '0x818': '0x1', '0x828': '0x1'}
# 0 4096 True 4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8
# 1 4096 True 4238d9ed...fba8
# 2 4096 True 4238d9ed...fba8

# boottime content (multiset) unchanged
diff <(sort artifacts/a6700-boot/cp-run-212-tdlaif-diag/boottime.strings.txt) \
     <(sort artifacts/a6700-boot/cp-run-243-tdlaif-n3-diag/boottime.strings.txt) && echo identical

# the static census (new, git-ignored scanner)
S=artifacts/a6700-boot/analysis/cp-tdlaif2/scan.py
$P $S bases        # five bases; 0xB928A8 add.w r5,#0x2a000 -> 0xF3A58000
$P $S open         # memory operands of FUN_00540130 (the +0x804..+0x828 block)
$P $S case2        # case-2 body 0x54022E..0x540252: ports 0x1C/0x1D/0x0E/0x0F
$P $S ports        # rows 28/29/14/15: base 0xF3858000, secs, fields, cfg bytes
$P $S dump         # CAMTDL2 descriptor reads 0x25E782..0x25E87C, max +0x3AC
$P $S sweep        # literals, movw/movt pairs, movt sites
$P $S verify       # predicted 0xF3858008 = 0x00001111; delta 0x200000

# the sibling sweeps (E9264 helper, unchanged)
T=artifacts/a6700-boot/analysis/cp-f3a2/scan.py
$P $T movt 0xf3a5    # 2 sites: 0x25E782 (this page) and 0x7948E8 (0xF3A50000)
$P $T movt 0xf385    # 17 sites, all 0xF3850xxx
$P $T abs 0xF3A58000 # 0 words
$P $T abs 0x019C9950 # 0 words
$P $T imm 0x400 0x900 0x53F000 0x541000     # only the shared open/family sites
$P $T imm 0x800 0x880 0xB92500 0xB93200     # the family method sites (46 hits)

# Ghidra (read-only: decompile and disassembly; no rename/retype/save/re-analyze)
#   force_decompile 0x540130, 0xb92880           program=cpapp-b.bin
#   disassemble_bytes 0x540130:0xC0, 0x540220:0x40, 0xb92880:0x58,
#                     0x25e760:0xE0, 0x25e83c:0xC0, 0x25e688:0x60, 0x25e58e:0x50
#   read_memory 0x010E391C+12*port (ports 0x0E,0x0F,0x1A,0x1C,0x1D),
#               0x010E50D4+4*port (name pointers), 0xf36b96/0xf36ba4/0xf36bb2/0xf36bc0/
#               0xf36bce/0xf36d36 (dump labels and format), 0xccd280 (unit-index table)
#   get_functions 0x25e782 -> FUN_007654e4 (body 0x0025DB90..0x007654F3)
```

Static check output (`scan.py`, abridged, verbatim):

```text
derived bases: {'0xb92890': '0xf3a2e000', '0xb9289a': '0xf3a2f000', '0xb928a8': '0xf3a58000',
                '0xb928be': '0xf40a0000', '0xb928cc': '0xf3c80000'}
port 0x0E (14)  base 0xF3858000  sec 0xF3858300  field 2  cfg 1  PBL_AIC_PORT_G0_CAMTDL2_W0
port 0x0F (15)  base 0xF3858000  sec 0xF3858380  field 3  cfg 1  PBL_AIC_PORT_G0_CAMTDL2_W1
port 0x1C (28)  base 0xF3858000  sec 0xF3858200  field 0  cfg 0  PBL_AIC_PORT_G1_CAMTDL2_R0
port 0x1D (29)  base 0xF3858000  sec 0xF3858280  field 1  cfg 0  PBL_AIC_PORT_G1_CAMTDL2_R1
max page-relative word end (dump, group 2): +0x3B0
predicted F3858008 end state: 0x00001111 (ports 28/29/14/15)
AIF page offsets written by the open (group 2): +0x804=0x440, +0x808 RMW bic 1/0x10, +0x818=1, +0x828=1
SetParamAif unit index for idx 2: {0,0,1,1,2}[2] = 1
AIF page = 0xF3A58000; AIC page = 0xF3858000; delta = 0x200000
literal words == 0xF3A58000: 0
literal words == 0x019C9950: 0
literal words == 0xF3858000: 4  0x010E39C4 0x010E39D0 0x010E3A6C 0x010E3A78
movt #0xf3a5: 2 raw sites  0x0025E786 0x007948E8
movt #0xf385: 17 raw sites  0x0079466E 0x00794694 0x007946BA 0x007946E0 0x00794706 0x0079472C ...
movt #0xf3a2: 4 raw sites  0x0025E592 0x0025E68C 0x0050AB46 0x00B9288C
movw/movt pair == 0xf3a58000: 0
movw/movt pair == 0xf3a58200: 1  0x0025E782/0x0025E786->0xf3a58200
movw/movt pair == 0xf3858000: 0
movw/movt pair == 0xf3a2f000: 0
movw/movt pair == 0xf3a2e000: 1  0x00B92884/0x00B9288C->0xf3a2e000
high halfwords built by a movw/movt pair in 0xF380..0xF3FF:
  f382 f383 f385 f392 f393 f395 f3a2 f3a5 f3c1 f3c2 f3c3 f3c8
```

(The scanner prints a word *end*: `+0x3B0` is the byte after the last word, i.e. the read at
`+0x3AC`.)

One sweep caveat recorded for accuracy: `movt #0xf3a2` has a **fourth** site that the E9264
scanner did not pair - `0x50AB46 movt r4,#0xf3a2` after `0x50AB42 movs r4,#8`, giving
`r4 = 0xF3A20008` and a read/write/read-back test of the **`0xF3A20000`** page (`0x50AB4A..50`,
`str r3,[r4,#0]`). It is not this page and not the group family; it is a bus probe of a
different `0xF3A2` page, and it means "only three halves exist in the image" (E9264 §4.7)
should read "three *movw/movt pairs* plus this one movs/movt pair" [O].

Static closure check: no word in the image equals `0xF3A58000` or the group-2 object, no
`movw/movt` pair builds the page base or its AIC base, the only `0xF3A5xxxx` pair is the dump's
`0xF3A58200`, the only `0xF3858000` literals are the four port-table rows, and every
page-relative access in code is one of the shared open/family/dump sites of §3.3/§3.4. No other
code path into `0xF3A58000` was found [O sweeps, I for "no other path": a base could in
principle be synthesised by arithmetic from a non-literal register, which the base-list
construction makes implausible but not impossible].

## 10. Next boundary

1. **Nothing to implement for the group-2 page itself**: `N = 3` of `cp-tdlaif-ports` and the
   index-matched pair alias already cover it, and `cp-run-243`/`244` measured the end state,
   the pair identity and the stop move. Record the remaining `(3,2)` run (§8.8) only if the
   `0xF3858008` proof is wanted directly.
2. **Next frontier is not an AIF page**: `0xF40A0804` (write `0x660`, PC `0x0054017C`) is a
   `cp-camtdl-ports` N=4 word, so the next change is the dual-role page `0xF40A0000` - its
   combined AIC + AIF census, one plain page, no alias (E9268 §5.2/§7), and its own receipt
   (`--cp-camtdl-ports 4`).
3. **Not for the next change**: the family methods and `SetParamAif` of groups 0..2 (§8.3/§8.4),
   the hardware alias (§8.1), the descriptor producer (§8.5), and `0xF3410158`/`0xF3820158`
   which follow the dual-role pages in the measured order.
