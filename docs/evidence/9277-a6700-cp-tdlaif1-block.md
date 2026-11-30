# E9277 - ILCE-6700 CP: the group-1 `TDL::TdlAif` page `0xF3A2F000` - static census, one-page extent, the coupled AIF/AIC pair contract `cp-tdlaif-ports=N` and the expected next stop

Date: 2026-11-30. **Static analysis only.** No QEMU run, no camera, USB, SD, host `/dev/mem`
or service-mode access, no machine, runner, test or shared-document edit, no `knowledge_map build`,
no `render_research_status --write`. Labels: **[O]** observed in image bytes, a Ghidra decompile,
a recorded guest measurement or the machine source; **[I]** inference from [O] facts; **[A]**
assumption (a chosen value or a derived prediction, not measured); **[U]** unknown.

**Scope.** E9269 measured the write of `0x440` to `0xF3A2F804` (PC `0x0054017C`) as the first
unmapped access once the CAMTDL0 AIC family was mapped. This record is the census of that page
(group 1), in the form of [E9264](9264-a6700-cp-f3a2e800-block.md): the open path, every access
with offset/width/value, which reads are branched on, the extent, the contract, and the expected
next stop. It also settles the coupling rule that [E9272](9272-a6700-ghidra-crosscheck.md) §2.3
asked for, because the working tree already couples the group-0 pair.

**Result.**

* The group-1 page is `0xF3A2F000` = `0xF3A2E000 + 0x1000`, and it is the **same open** as group 0.
  Ghidra's `FUN_0076dbfa` (the `CamTdl` unit-0 constructor) calls
  `FUN_00540130(0x19c9754, 1, 0xf3a2f000)` [O]; capstone shows the base built as
  `add.w r2, r5, #0x1000` at `0xB9289A` [O]. The image holds **no literal** `0xF3A2F000`
  (`scan.py abs` = 0 words), so the group-1 base is arithmetic, not a table entry [O].
* The page's **measured** census is the same four words as group 0, with the same values and PCs:
  `+0x804 = 0x440` (write, `0x54017C`), `+0x808` (read, `0x54019E`, value 0), `+0x818 = 1`
  (write, `0x5401C0`), `+0x828 = 1` (write, `0x5401C4`) [O code; the value/PC pairs are the same
  instructions as E9264 §4.1, re-read here]. The mode word is `0x440` because `idx = 1 < 3` [O].
* The **static** census of the page is the group-0 census of E9264 §4 with the same 25 offsets,
  plus the group-1 read-only dump words `+0x204..+0x3AC` (§3.3). Every access is 4 bytes; no
  access is branched on or polled [O].
* **Extent: exactly one 4 KiB page** `0xF3A2F000` [O static, A for the storage model]: offsets
  `+0x000..+0x1FF` are never touched, the highest offset is `+0x874`, the highest descriptor word
  is `+0x3AC` (dump), and nothing is above `+0x900`.
* **Expected end state** after the group-1 open (before any later stop or start) [A from the
  code, not measured]: `+0x804 = 0x440`, `+0x808 = 0`, `+0x818 = 1`, `+0x828 = 1`, all other
  words 0.
* **Contract [A]:** replace the group-0-only boolean with a counted `cp-tdlaif-ports=N` (`0..3`,
  default 0) mapping the pure AIF pages `0xF3A2E000`, `0xF3A2F000`, `0xF3A58000` in measured order.
  **The AIF page and the AIC page of one group are one storage** (§5): when both are on, one
  storage is created at the AIF base and the AIC base is a `cp_alias_regs` alias of it. This
  generalises the coupling already in the working tree from pair 0 to pairs 0..2.
* **Expected next fail-closed stop with `cp-tdlaif-ports=2 cp-camtdl-ports=1`** [A, derived from the
  measured order]: **read of `0xF382F008`, value `0x0`, PC `0x00B44894`** - the group-1 AIC port RMW
  (ports `0x1A/0x1B/0x0C/0x0D`, base `0xF382F000`, field 0) after the four AIF words.

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (re-verified by the script) |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (read only) | working-tree copy, uncommitted: contains `cp_alias_regs` (line 750) and its use for pair 0 (line 2722); not measured by any run |
| Ghidra 12.1.4, `cpapp-b.bin` (read only) | `force_decompile` of `0x540130` (`FUN_00540130`) and `0xb92880` (folded into `FUN_0076dbfa`); `disassemble_bytes` `0x540200`. Language variant reported as `v7` with `variant_ambiguous = true` (the loader's choice); the register, offset and width of every access used here agree with capstone |
| Port table | `0x010E391C + 12*port` (`base`, `sec`, field at `+9`) and names `0x010E50D4` (read by the script; file `artifacts/a6700-boot/analysis/cp-aif-port/port-table.txt` agrees) |
| Disassembler | capstone 5.0.7 (`$HOME/qemu-a6700-build/venv`) via `artifacts/a6700-boot/analysis/cp-stream-link/dump.py` |
| Static check (new, git-ignored) | `artifacts/a6700-boot/analysis/cp-tdlaif1/scan.py` (subcommands `open`, `bases`, `dump`, `ports`, `verify`); the sweeps of E9264 (`cp-f3a2/scan.py movt/abs/imm`) were re-run |
| Address conversion | `tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra --value <va>` (kind `flat`, Ghidra base `0x108000`) |

**Address convention.** Flat ARM32 image. Ghidra address = guest VA; **file offset = VA - 0x108000**.
Checked with the authority script: `0x54017C -> file offset 0x43817C`, `0x540130 -> 0x438130`,
`0xB92880 -> 0xA8A880`. Every address below is a runtime VA usable unchanged against the guest.
The group objects are `.bss` (`0x019C9558 + idx*0x1FC`); group 1 is `0x019C9754` [O].

## 2. The open path for group 1 (`FUN_00540130`, idx 1)

Caller and base [O]:

```
Ghidra FUN_0076dbfa (= 0xB92880 open loop):
  FUN_00540130(0x19c9558, 0, 0xf3a2e000)
  FUN_00540130(0x19c9754, 1, 0xf3a2f000)   <- group 1
  FUN_00540130(0x19c9950, 2, 0xf3a58000)
  FUN_00540130(0x19c9b4c, 3, 0xf40a0000)
  FUN_00540130(0x19c9d48, 4, 0xf3c80000)
capstone: 0xB9289A  add.w r2, r5, #0x1000      ; r5 = 0xF3A2E000 (movw/movt at 0xB92884/0xB9288C)
```

The open for `idx = 1` (Ghidra and capstone agree line for line):

| PC | Instruction | Effect for group 1 |
| --- | --- | --- |
| `0x540140` | `strd r2, r1, [r4, #0x1dc]` | `obj+0x1DC = 0xF3A2F000`, `obj+0x1E0 = 1` |
| `0x54014C..0x540156` | `cmp r1,#3; bhs; mov.w r0,#0x440; str [r4,#0x1e8]` | idx < 3: mode `0x440` |
| `0x54017C` | `str.w r0, [r2, #0x804]` | **measured write `+0x804 = 0x440`** |
| `0x54019A` | `strb.w r0, [r4, #0x1d9]` | object flag (not on the page) |
| `0x54019E` | `ldr.w r0, [r2, #0x808]` | **measured read `+0x808`** (value 0) |
| `0x5401A6` | `str.w r0, [r2, #0x808]` | `+0x808 &= ~1` (bit 0 cleared, stored back) |
| `0x5401AA..0x5401AE` | `ldr r0,[r4,#0x1dc]; ldr.w r1,[r0,#0x808]` | base reloaded from `obj+0x1DC`, same word |
| `0x5401B6` | `str.w r1, [r0, #0x808]` | `+0x808 &= ~0x10` (bit 4 cleared, stored back) |
| `0x5401BC..0x5401C0` | `ldr.w r0,[r4,#0x1dc]; str.w r1,[r0,#0x818]` | **measured write `+0x818 = 1`** |
| `0x5401C4` | `str.w r1, [r0, #0x828]` | **measured write `+0x828 = 1`** |
| `0x5401D4..0x5401DC` | `ldr r0,[r4,#0x1e0]; cmp #4; bhi; tbb [pc,r0]` | dispatch on idx = 1 |
| `0x54020A..0x54022C` | `mov r0,r8; movs r1,#0x1a; movs r2,#1; bl 0xB930A4` (ports `0x1A`, `0x1B`, `0x0C`, `0x0D`) | case 1 body (E9264 §4.2 / E9268 §2 row set) |

The `idx` switch registers ports `0x1A`, `0x1B` (flag 1, R0/R1) and `0x0C`, `0x0D` (flag 1,
W0/W1) through `0xB930A4 -> 0xB45542 -> 0xB4486E` [O]. `0xB4486E` is the AIC 4-bit-field RMW of
`base + 0x08` (E9268 §3.2, E9272 §2.2). For group 1 the base is `0xF382F000` [O port table]:

| Port | Name | Base | Secondary | Field (shift) |
| ---: | --- | --- | --- | ---: |
| `0x1A` (26) | `PBL_AIC_PORT_G1_CAMTDL1_R0` | `0xF382F000` | `0xF382F200` | 0 (0) |
| `0x1B` (27) | `PBL_AIC_PORT_G1_CAMTDL1_R1` | `0xF382F000` | `0xF382F280` | 1 (4) |
| `0x0C` (12) | `PBL_AIC_PORT_G0_CAMTDL1_W0` | `0xF382F000` | `0xF382F300` | 2 (8) |
| `0x0D` (13) | `PBL_AIC_PORT_G0_CAMTDL1_W1` | `0xF382F000` | `0xF382F380` | 3 (12) |

Predicted end state of `0xF382F008` [O computed from the table by `scan.py verify`]: `0x00001111`.
The first of these four RMWs reads `0xF382F008` at `0xB44894` (value 0): that is the next stop
once the group-1 AIF page answers (§7).

## 3. Access census of `0xF3A2F000`

### 3.1 Measured (E9261/E9265/E9269 distinct-address lists and E9268 §3.1)

The only group-1 AIF accesses recorded by any run are the four words of §2, and only the first
one is in a recorded list [O]:

| Address | Off | Width | Dir | Value | PC | Status |
| --- | --- | ---: | --- | --- | --- | --- |
| `0xF3A2F804` | `+0x804` | 4 | write | `0x00000440` | `0x0054017C` | measured (`cp-run-223`, `cp-run-224`, E9269 §3-§4) |
| `0xF3A2F808` | `+0x808` | 4 | read | `0x0` | `0x0054019E` | in the code and in the diagnostic list order (E9269 §4); value stored back |
| `0xF3A2F818` | `+0x818` | 4 | write | `0x1` | `0x005401C0` | measured order (E9269 §4 list) |
| `0xF3A2F828` | `+0x828` | 4 | write | `0x1` | `0x005401C4` | measured order (E9269 §4 list) |

The E9269 diagnostic (`cp-run-224`, 64-entry distinct list) shows exactly these four words in
that order, and the group-2 words `0xF3A58804/808/818/828` after them [O]. Both `+0x808` RMWs of
§2 are in the code and not in the distinct list [O source, I reading]. No measured run has yet
dumped `0xF3A2F000`, so the end state of §1 is **[A]**.

### 3.2 Static (the whole page)

The open writes/reads only `+0x804/+0x808/+0x818/+0x828` (§2) [O]. The object-driven family
methods of E9264 §4.3/§4.4 run on the same page through `obj+0x1DC` (group-1 object `0x019C9754`)
and use the same offsets as group 0 [O code, U reach]:

| Offset | Access | Function | Reached |
| --- | --- | --- | --- |
| `+0x800` | write `{0,0,1,1,2}[idx] = 0` for idx 1 | `SetParamAif` `0x5403DE` (`cc d280` table) | [U] |
| `+0x808` | RMW `bic 1`, `bic 0x10`; `orr 1`, `orr 0x10` | `0xB92AA8`, `0xB92B86`, `0xB92C0C` | [U] |
| `+0x810`, `+0x820` | write `1` (start) or `0` (stop) | `0xB92AEC`, `0xB92B86` | [U] |
| `+0x814`, `+0x824` | write `0` / `1` | `0xB92AA8`, `0xB92B86`, `0xB92C0C` | [U] |
| `+0x818`, `+0x828` | write `mode^1` / `0` / `1` | `0xB92AA8`, `0xB92B86`, `0xB92C0C` | [U] (the open is measured) |
| `+0x830..+0x83C`, `+0x844..+0x84C`, `+0x874` | write (input window, 8-byte units) | `0xB92E86` | [U] |
| `+0x854..+0x870` | write (output window) | `0xB92F6A` | [U] |

The family methods are gated by `obj+0x1D8/+0x1D9/+0x1E4` and by `client+9` (E9268 §3.4); none is
reached in the measured window [U reach, as for group 0].

### 3.3 The CAMTDL1 descriptor dump (read only, `0x25E688..0x25E75C`)

The dump is the `CamCore: AIF dump` path of E9264 §4.5 (block `FUN_007654E4`, E9272 §2.4). The
group-1 section loads `0xF3A2F204` into `r5` at `0x25E688/0x25E68C` and then reads (all
word loads; decode by `scan.py dump`) [O]:

| Offsets read | Block |
| --- | --- |
| `+0x204`, `+0x210`, `+0x224`, `+0x22C` | block 0 (`AifR0`) |
| `+0x280`, `+0x284`, `+0x290`, `+0x2A4`, `+0x2AC` | block 1 (`AifR1`) |
| `+0x300`, `+0x304`, `+0x310`, `+0x324`, `+0x32C` | block 2 (`AifW0`) |
| `+0x380`, `+0x384`, `+0x390`, `+0x3A4`, `+0x3AC` | block 3 (`AifW1`) |

* The maximum read is `+0x3AC` [O]. The label set and the `printf` calls are as E9264 §4.5.
* E9264 §4.5 lists a `+0x200` read for the CAMTDL0 dump; the CAMTDL1 section (this record) has
  **no** `+0x200` read, only `+0x204` [O]. The CAMTDL0 section was not re-decoded here [U].
* The dump words only feed `printf` arguments (`0xB287B4`); no branch consumes them [O].

### 3.4 Reads that are branched on or polled

**None** [O]. The `+0x808` value is only ever `bic`/`orr`-ed and stored back (§2). The dump
words only reach `printf`. The only control flow on the page is the `idx` switch and the
object flags, which are not page words [O].

### 3.5 Absolute-address and field sweeps

* `movt 0xf3a2` finds three sites: `0xB92884/0xB9288C` (builds `0xF3A2E000`, the open loop),
  `0x25E58E` (`0xF3A2E200`, dump) and `0x25E688/0x25E68C` (`0xF3A2F204`, dump) [O].
* `abs 0xF3A2F000` = 0 words and `abs 0x019C9754` = 0 words [O]: the group-1 base and object are
  arithmetic (`add.w` on `r5`, object stride `0x1FC`), never literal.
* `movt 0xf3a5` finds `0x25E782` (`0xF3A58200`, CAMTDL2 dump) and `0x7948E8` (`0xF3A50700`, a
  different page) [O, E9264 §4.7].
* The encoding-level sweep for `+0x800..+0x874` (E9264 §4.7 `imm`) is unchanged by this record:
  the group-1 page adds **no** code site beyond the open and the family methods of §3.2 [O].

## 4. Sub-page structure and extent

| Range | Access | Reading |
| --- | --- | --- |
| `+0x000..+0x1FF` | none | the AIF page does not hold the port words (those are `0xF382F000`'s, §5) [O] |
| `+0x200 + 0x80p`, p=0..3 | read only, dump `0x25E688` | four AIF descriptor blocks `AifR0/R1/W0/W1`; words `+0x04/+0x10/+0x24/+0x2C` of each [O offsets, I grouping] |
| `+0x800` | write (SetParamAif) | TDL unit index of the group [U reach] |
| `+0x804` | write `0x440` | mode/size word of the group (measured) |
| `+0x808` | RMW only | two status/ack bits (bit 0 and bit 4) [O pattern] |
| `+0x810..+0x828` | write | two channel triples (`+0x810/814/818`, `+0x820/824/828`) [O] |
| `+0x830..+0x874` | write | input/output window words [U reach] |
| `+0x880..+0xFFF` | none | no access in the image [O] |

**Measured extent: four words** (`+0x804..+0x828`) [O]. **Static extent: one page** (max
`+0x874` writes, `+0x3AC` reads) [O]. **Smallest safe page set for the boot path: exactly
`0xF3A2F000`** [A]. The group-1 AIC page `0xF382F000` is reached in the same open (§2) and is a
different page (§5).

## 5. The AIF/AIC pairs and the coupling rule (E9272 §2.3)

E9272 §2.3 asked that `0xF3A2Exxx` and `0xF382Exxx` never be held as two independent storages
if both are mapped. The image gives the following for each pair [O]:

| Group | AIF page | AIC port page | Difference | AIF offsets used | AIC offsets used | Overlap |
| ---: | --- | --- | --- | --- | --- | --- |
| 0 | `0xF3A2E000` | `0xF382E000` | `0x200000` | `+0x200..+0x3AC` (dump, E9264 §4.5 [O]), `+0x800..+0x874` | `+0x08`, `+0x00..+0x18`, `sec +0x200..+0x3EC` | the `+0x200..+0x3EC` descriptor words only |
| 1 | `0xF3A2F000` | `0xF382F000` | `0x200000` | `+0x204..+0x3AC` (dump, §3.3 [O]), `+0x800..+0x874` | same | same |
| 2 | `0xF3A58000` | `0xF3858000` | `0x200000` | `+0x200..+0x3AC` (dump, E9264 [O]), `+0x800..+0x874` | same | same |

Groups 0 and 2 are read from E9264 and the same dump pattern; only group 1 was decoded again in this record [O/I].

* **The overlap is exactly the descriptor blocks, and the image says they are one register file**:
  the AIF dump reads `+0x200 + 0x80p` of the AIF page, and the port table's `sec` for the same
  ports is `page + 0x200 + 0x80p` of the AIC page [O, E9272 §2.3 point 1]. For groups 0..2 the
  two are the same offsets (`sec` is `+0x200/+0x280/+0x300/+0x380` on the AIC page; E9268 §5.1
  point 3). The G4 counterexample of E9268 §5.1 point 4 is for the dual-role group 4 only and does
  not apply to pairs 0..2 [O].
* **No other offset is shared.** AIC API words are `+0x00..+0x18`; AIF control words are
  `+0x800..+0x874`. So a single storage never mixes a control word of one view with a control
  word of the other [O offset sets].
* **Consequence.** Two independent storages would make the AIF dump print zeros where the
  AIC port API has programmed descriptor words - a fabricated split that the image does not
  make (E9272 §2.3). One storage at two bases (an alias) keeps the dump equal to the programmed
  words and changes no decision (no code path reads the two views against each other, E9268
  §5.1 point 6) [A].
* **Working tree today.** `sony-a6700-cp.c` already creates one storage at `0xF3A2E000` and an
  alias at `0xF382E000` (`cp_alias_regs`, lines 2707-2725) for pair 0 only [O]. That coupling was
  added after E9269 (whose runs had independent storage, E9269 §2 "no alias region") and has
  **not been measured** [U run].
* **Dual-role pages are not paired.** `0xF40A0000` and `0xF3C80000` hold both the AIC ports and
  the AIF words in one page (E9268 §5.2), so they stay single plain pages in `cp-camtdl-ports`
  and need no alias [O].

**The rule [A]** (generalises the pair-0 code to pairs 0..2):

* `AIF_BASES = {0xF3A2E000, 0xF3A2F000, 0xF3A58000}`, `AIC_BASES = cp_camtdl_ports_bases[0..2] =
  {0xF382E000, 0xF382F000, 0xF3858000}`; pair `i` is `(AIF_BASES[i], AIC_BASES[i])`.
* For `i` in `0..2`: `aif_on = i < cp-tdlaif-ports`, `aic_on = i < cp-camtdl-ports`.
  * both on: one `cp_create_regs` storage at `AIF_BASES[i]`, and `cp_alias_regs` at
    `AIC_BASES[i]` (the existing convention: storage at the AIF base);
  * only AIF on: plain storage at `AIF_BASES[i]`;
  * only AIC on: plain storage at `AIC_BASES[i]` (unchanged from E9269).
* `i` = 3 and 4 (dual-role) are AIC-only, as in E9269.
* The order-dependence of the current loop (the `i == 0 && tdlaif_mr` special case) is removed:
  both decisions are made from the two counts, not from creation order.

## 6. Proposed contract `[A]` - `cp-tdlaif-ports=N` (counted, default 0)

* One `uint32` machine property `cp-tdlaif-ports`, default `0`, valid `0..3`, refused above
  `CP_TDLAIF_PAGES = 3` with the same error shape as `cp-camtdl-ports`. It **supersedes** the
  boolean `cp-tdlaif-window` (`N = 1` maps exactly the page the boolean maps). The boolean is
  not kept as a second property.
* One runner flag `--cp-tdlaif-ports N`, emitted as `,cp-tdlaif-ports=N` only when `N > 0`, in the
  position of the boolean flag (after `--cp-camtdl-window`, before `--cp-camtdl-ports`); recorded
  as `cp_tdlaif_ports` in `summary.json`. The default command stays byte-identical.
* When `N >= 1` it maps **exactly the first N pages** of the measured order, one 4 KiB
  plain-storage region each (or the pair rule of §5 when the AIC page is also on): reset 0,
  writes read back, whole-word writes, no exception word, no side effect.

| N | AIF page | Role |
| ---: | --- | --- |
| 1 | `0xF3A2E000` | group 0 (E9264; the boolean's page) |
| 2 | `0xF3A2F000` | group 1 (this record) |
| 3 | `0xF3A58000` | group 2 (E9264 §2 row 2; same open) |

* **No exception word.** The group-1 page holds only the four open words and the RMW word
  `+0x808`, and no read of it is branched on (§3.4) [O].
* **Explicitly not modelled** [A]:
  * no hardware status: `+0x808` bits and the `+0x810..+0x828` triples stay as the guest wrote
    them; no busy/ack/error flag;
  * no descriptor producer: the `+0x204..+0x3AC` words are 0 until the guest writes the port
    `sec` words (AIC side) - the AIF hardware that would set them is [U];
  * no transfer: `+0x800`, `+0x804`, `+0x830..+0x874` are programming words, no AIF/DMA engine is
    started or completed;
  * no interrupt, no clock;
  * no `0x10000` window and no "group family" shortcut;
  * no alias claim beyond the §5 rule: one storage per pair, the alias is the model choice [A],
    the hardware decode stays [U] (E9272 §2.3).
* The contract comment cites this record (§2 open path, §3.1 measured words, §4 extent, §5 pair
  rule) and E9264/E9268/E9272.

### 6.1 Acceptance checks [A] (each needs its own run; none is claimed here)

1. **Control (`N = 0`)**: `cp-run-192`/`cp-run-210` reproduced; the first unmapped access is the
   write `0xF3A2E804` (PC `0x0054017C`) at N=0, or the read `0xF382E008` with `cp-camtdl-ports=1`
   alone (E9269 §3).
2. **`cp-tdlaif-ports=2 cp-camtdl-ports=1`**: exactly one `UNMAPPED` line, the read `0xF382F008`,
   val `0x0`, PC `0x00B44894`; no `0xF3A2F` line in `stderr.log`.
3. **Pair-0 coupling (alias check)** in the same run, with `--dump-mem` on both views at the stop:
   `0xF3A2E000:0x1000` and `0xF382E000:0x1000` must be **byte-identical** [A]; predicted content:
   `+0x08 = 0x00001111`, `+0x804 = 0x440`, `+0x808 = 0`, `+0x818 = 1`, `+0x828 = 1`, all other
   words 0.
4. **Group-1 page dump at the stop** `0xF3A2F000:0x1000`: predicted `+0x804 = 0x440`,
   `+0x808 = 0`, `+0x818 = 1`, `+0x828 = 1`, all other words 0 (the AIC side `0xF382F000` is
   not mapped, so its `+0x08` is absent by construction).
5. **Boottime**: the 96 `boottime` strings stay byte-identical to `cp-run-192`'s (the page has no
   reader that a guest decision depends on, E9268 §3.4) [I, to be measured].

## 7. Expected next stop

The fail-closed stop follows the measured access order of E9268 §8 / E9269 §4, with each step
answered by the page it needs [O order, A for each prediction]:

| `cp-tdlaif-ports` (AIF N) | `cp-camtdl-ports` (AIC N) | First unmapped access | PC | Basis |
| ---: | ---: | --- | --- | --- |
| 0 | 0 | write `0xF3A2E804` = `0x440` | `0x0054017C` | cp-run-192 (measured) |
| 1 | 0 | read `0xF382E008` = 0 | `0x00B44894` | cp-run-210 / 221 (measured) |
| 1 | 1 | write `0xF3A2F804` = `0x440` | `0x0054017C` | cp-run-223 (measured) |
| **2** | **1** | **read `0xF382F008` = 0** | **`0x00B44894`** | **this record [A]** |
| 2 | 2 | write `0xF3A58804` = `0x440` | `0x0054017C` | [A] |
| 3 | 2 | read `0xF3858008` = 0 | `0x00B44894` | [A] |
| 3 | 3 | write `0xF40A0804` = `0x660` | `0x0054017C` | [A] (E9268 §8 order) |
| 3 | 5 | write `0xF3410158` = 1 | `0x0076CA86` | [A] (E9268 §8 / E9269 §4) |

Derivation of the **bold row**: the group-1 open is the measured `0x54017C..0x5401C4` AIF block
(§2), then the case-1 registrations, whose first RMW is `0xB44894` on `0xF382F008` (§2 table).
With the group-1 AIF page mapped the four AIF words are answered; with `cp-camtdl-ports = 1`
the group-0 AIC page is answered, and the group-1 AIC word is the first unmapped access. This
matches E9268 §8 ("`0xF382F008` only becomes the stop after `0xF3A2F000` is mapped").

## 8. Open questions

1. **Hardware alias of the pairs** [U]. §5 chooses one storage per pair as the model; the image
   proves the offsets and the descriptor identity, not the flip-flops.
2. **The group-1 mode word** `0x440` is the same as group 0 [O]. Its bit meaning and the units of the
   size limit are [U] (E9264 §9.2).
3. **When the family methods run** (`0xB92AA8`, `0xB92AEC`, `0xB92B86`, `0xB92C0C`) [U reach]. Their
   `+0x810..+0x828` writes are static-only until a recorded run reaches them.
4. **Whether the group-1 dump's descriptor words are the group-1 AIC `sec` words** [A]: the same
   argument as group 0 (§5) applies, but no measured run dumps both views of group 1.
5. **CAMTDL0 `+0x200` read** (E9264 §4.5) vs the CAMTDL1 section with no `+0x200` read [O both].
   The CAMTDL0 section was not re-decoded here; it affects only a debug print [I].
6. **Ghidra variant**: `FUN_00540130` is decompiled under the loader's guessed `v7` variant
   (`variant_ambiguous = true`). The accesses of §2 (register, offset, width) agree with capstone; a
   different ARM variant would not change the Thumb-2 encodings used here [I].
7. **The pair-0 coupling is unmeasured** [U run]: the working-tree alias (§5) has no receipt yet.
8. **Group-2 page** `0xF3A58000`: the same open, census and pair rule by construction [I]; the
   group-2 AIC page `0xF3858000` and the `0xF3A58804` stop are unmeasured [U].

## 9. Receipts and commands

```sh
# image and conversion (read-only)
shasum -a 256 artifacts/a6700-boot/cp-fw/cpapp-b.bin
# 61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559
P=$HOME/qemu-a6700-build/venv/bin/python
$P -m tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra --value 0x54017c
# cpapp-b.bin: ghidra 0x54017c -> file-offset 0x43817c

# static check (new, git-ignored under artifacts/)
S=artifacts/a6700-boot/analysis/cp-tdlaif1/scan.py
$P $S bases        # derived bases, incl. group 1 = 0xF3A2F000 (add.w r5, #0x1000 at 0xB9289A)
$P $S open         # memory operands of FUN_00540130
$P $S ports        # AIC rows 10..15, 24..29 (group 1: 26/27/12/13 base 0xF382F000)
$P $S dump         # CAMTDL1 descriptor dump operands 0x25E688..0x25E782; max +0x3AC
$P $S verify       # predicted F382F008 end state 0x00001111; delta 0x200000

# the sibling sweeps (E9264 scanner, unchanged)
T=artifacts/a6700-boot/analysis/cp-f3a2/scan.py
$P $T movt 0xf3a2  # 3 sites: 0xB92884, 0x25E58E, 0x25E688
$P $T abs 0xF3A2F000   # 0 words
$P $T abs 0x019C9754   # 0 words
$P $T movt 0xf3a5  # 2 sites: 0x25E782 (CAMTDL2 dump), 0x7948E8 (other page)

# disassembly (Thumb)
D=artifacts/a6700-boot/analysis/cp-stream-link/dump.py
$P $D dis 0x540130 0xC0 thumb    # FUN_00540130 (the open)
$P $D dis 0x540200 0x40 thumb    # case 1 registrations at 0x54020A
$P $D dis 0x25E688 0xD0 thumb    # CAMTDL1 descriptor dump

# Ghidra (read-only: decompile and disassembly; no rename/retype/save/re-analyze)
#   force_decompile address=0x540130  program=cpapp-b.bin
#   force_decompile address=0xb92880  program=cpapp-b.bin   (folded into FUN_0076dbfa)
#   disassemble_bytes start_address=0x540200 length=0x40 program=cpapp-b.bin
```

Static check output (`scan.py`, abridged, verbatim):

```text
derived bases: {'0xb92890': '0xf3a2e000', '0xb9289a': '0xf3a2f000', '0xb928a8': '0xf3a58000',
                '0xb928be': '0xf40a0000', '0xb928cc': '0xf3c80000'}
port 0x1A (26)  base 0xF382F000  sec 0xF382F200  field 0  PBL_AIC_PORT_G1_CAMTDL1_R0
port 0x1B (27)  base 0xF382F000  sec 0xF382F280  field 1  PBL_AIC_PORT_G1_CAMTDL1_R1
port 0x0C (12)  base 0xF382F000  sec 0xF382F300  field 2  PBL_AIC_PORT_G0_CAMTDL1_W0
port 0x0D (13)  base 0xF382F000  sec 0xF382F380  field 3  PBL_AIC_PORT_G0_CAMTDL1_W1
max page-relative word end (dump, group 1): +0x3B0
predicted F382F008 end state: 0x00001111 (ports 26/27/12/13)
delta = 0x200000
```

## 10. Next boundary

1. **Implement the pair rule and `cp-tdlaif-ports=N`** (§5-§6) in one change, replacing the
   boolean `cp-tdlaif-window` and the pair-0 special case. The control `N = 0` must still stop at
   `0xF3A2E804`.
2. **Run** the acceptance of §6.1: `(2,1)` must stop at `0xF382F008` (read, `0xB44894`), and the
   pair-0 alias dumps must be byte-identical.
3. **Then** group 2 (`0xF3A58000`, `0xF3858000`) by the same rule (`(3,2)` predicted stop
   `0xF3858008`), and the dual-role pages are already covered by `cp-camtdl-ports` 4 and 5.
4. **Not for this change**: the `TdlAif` family methods (§8.3), the mode-word meaning (§8.2) and
   the hardware alias (§8.1).
