# A6700 CP backup generation: block A can never yield the B-type record

Date: 2026-11-30. Offline static analysis of the captured `Backup.bin` and
`cpapp-b.bin`; no QEMU run, camera, USB, SD or host `/dev/mem` access was made for
this record. Follows [E9218](../evidence/9218-a6700-cp-unit-config-stream-and-init1-progress.md),
[E9219](../evidence/9219-a6700-cp-device-decode-and-backup-placement.md),
[A6700_CP_RESOURCE_CONTRACT.md](A6700_CP_RESOURCE_CONTRACT.md) and
[A6700_CP_LOADER_STAGE.md](A6700_CP_LOADER_STAGE.md). Labels: **[O]** observed in
bytes, disassembly or a recorded measurement; **[I]** inference from [O];
**[A]** assumption (a chosen input, not derived); **[U]** unknown.

## 1. Inputs

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/run/fat/Backup.bin` | 2,351,065 B (`0x23DFD9`), SHA-256 `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `artifacts/a6700-boot/run/fat/Backup-cho.bin` | same size, SHA-256 `a3b62910f0cc36b774091a333de2d2d42e488e25d7bb27c271a4310e10f636d9` |
| `artifacts/a6700-boot/run/fat/Backup.bak` | same size, SHA-256 `047c1dfa9b6566cc9dc64ce3f72294d0000a8fed0cbccee1216120e8355e0864` |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 B (`0xABC4`), SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |

Tools: `python -m tools.research.cp_volume` (new, read-only), capstone 5.0.7 from
`~/qemu-a6700-build/venv` for Thumb-2 (`cpapp-b.bin`, VA = file + `0x108000`) and
AArch64 (`loader_spi.bin`, base `0xFE049000`), and the shared Ghidra program
`/cp/cpapp-b.bin` (read-only, only to confirm that six of the addresses below have
no function object; every byte fact here was re-read by this session). Receipts:
`artifacts/a6700-boot/analysis/cp-backup/measure.txt` (git-ignored).

---

## 2. The two blocks, field by field [O]

Both blocks start with the same shape. `+0x00`/`+0x04`/`+0x10`/`+0x24`/`+0x30`/
`+0x34`/`+0x38` and the `0x40`-byte banner are identical in the two blocks; every
other header byte differs. The complete header diff of block 0 (`file 0x0`) against
block 1 (`file 0xE4000`) is the byte set

```
0x08 0x14 0x15 0x19 0x1C 0x1D 0x1E 0x1F 0x20 0x21 0x22 0x23
0x28 0x2C 0x2D 0x3C 0x3D 0x3E
```

and the words are:

| Offset | Type | Block 0 | Block 1 | Read by |
| --- | --- | --- | --- | --- |
| `+0x00` | u32 | `0x04000000` | `0x04000000` | implied: the mount passes this as the base, the value is cpapp's literal |
| `+0x04` | u32 | `0xAAAAAAAA` | `0xAAAAAAAA` | **no reader found** |
| `+0x08` | u32 | `0x00000101` | `0x00000100` | **no reader of byte `+0x08`**; byte `+0x09` is `1` in both and is a RAM-only flag (`0xBCD73E` writes it, `0xBCD74E` reads it) |
| `+0x0C` | char[4] | `"BK4\0"` | `"BK4\0"` | `FUN_00551F48`/`FUN_00551FC0` (return `-1` on mismatch), `FUN_00551ED4`, `FUN_00BCD774` |
| `+0x10` | u32 | `0x333` (819) | `0x333` | `FUN_00BCD466` (`module >= count`), `FUN_00551F48` (record array = dir + 6*count), `FUN_00BCCF92` |
| `+0x14` | u32 | `0x9131` | `0x7FDA` | **no reader found** |
| `+0x18` | u32 | `0x37B60` | `0x31360` | `FUN_00BCD774` mode 0/1, `FUN_00BCD804` (chain/size) |
| `+0x1C` | u32 | `0xABEE5` | `0x128C79` | same |
| `+0x20` | u32 | `0x1EFABC2` | `0x948E0B6` | **no reader found**; changes with every write (see §3), so it is a checksum |
| `+0x24` | u32 | `0x30` | `0x30` | **no reader found** |
| `+0x28` | u32 | `1` | `0` | `FUN_0055009C` and `FUN_00550234` compare it with `1` to refuse writing a record whose tag has bit 0 set (returns `-3`, `mvn r5,#2`) |
| `+0x2C` | u32 | `0x10F4` | `0` | **no reader found**; increments once per write cycle (§3) |
| `+0x30` | u32 | `0` | `0` | **no reader found** |
| `+0x34` | u32 | `0` | `0` | **no reader found** |
| `+0x38` | u32 | `0x180507E9` | `0x180507E9` | **no reader found** |
| `+0x3C` | u32 | `0x00371B03` | `0x00330004` | **no reader found** |
| `+0x40` | ASCII | `"32001_06.2025052401"` | same | none |

"No reader found" is bounded, not absolute: every instruction that materialises
`0x019CA35C` is listed by `cp_image_index query xref` (11 sites: `0x551F4C`,
`0xBCD466`, `0xBCD51E`, `0xBCD556`, `0xBCD596`, `0xBCD68E`, `0xBCD6A6`,
`0xBCD714`, `0xBCD726`, `0xBCD73E`, `0xBCD74E`), the only
`struct` bytes those sites touch are `+0`, `+2`, `+9`, `+0x10`, `+0x18`, `+0x1C`
and `+0x28`, and `cp_volume` rejects any record whose payload would start inside
the header/directory/record area - neither block has one, so no resource read can
reach `+0x04/+0x08/+0x14/+0x20/+0x24/+0x2C/+0x30..+0x3C` as data either.

### 2.1 Chain arithmetic [O]

```
span(block) = round4k(u32[+0x18] + u32[+0x1C])          ; FUN_00BCD774(mode 0), FUN_00BCD804
block 0: round4k(0x37B60 + 0xABEE5) = round4k(0xE3A45) = 0xE4000  -> block 1 at file 0xE4000
block 1: round4k(0x31360 + 0x128C79) = round4k(0x159FD9) = 0x15A000 -> 0xE4000 + 0x15A000 = 0x23E000
file length 0x23DFD9 = last payload byte (data_offset 0x159FD8, type 1) = 0x27 bytes short of the rounded span
```

So both blocks declare load address `0x04000000` and the file is exactly one chain
`0 -> 0xE4000`; the final `0x27` bytes of block 1's span are the 4 KiB-page padding
and are not in the capture.

### 2.2 Directory and record tables [O]

Directory = `count` (819) entries of 6 bytes at `+0x100`; records = 6-byte
`{u16 tag; u24 data_offset; u8 type}` from `+0x100+6*count`.

| | Block 0 | Block 1 |
| --- | --- | --- |
| directory `0xFA` | file `0x6DC`: `54 02 06 51 00 00` = `{596, 20742}` | file `0xE46DC`: `5a 02 4e 71 00 00` = `{602, 29006}` |
| record for `0x00FA0182` | index `21128` at file `0x20362`: `00 00 64 03 07 08` = tag `0`, off `0x070364`, type `8` | index `29392` at file `0x110512`: `00 00 34 bc 06 08` = tag `0`, off `0x06BC34`, type `8` |
| payload | file `0x70364`: `00 40 0c 11 04 00 00 00` = `{0x110C4000, 4}` = `0x00000004_110C4000` | file `0x14FC34`: `00 8e a0 09 08 00 00 00` = `{0x09A08E00, 8}` = `0x00000008_09A08E00` |
| `0x00FA0191` | `{0x10524000, 4}` = `0x4_10524000` | `{0x09179000, 8}` = `0x8_09179000` |
| `0x00FA0183` | `{0x00019000, 0}` | `{0x00019000, 0}` |
| group `0x76` | directory `00 00 d4 3c 00 00` = `{0, 15572}` - **empty** | directory `01 00 66 51 00 00` = `{1, 20838}` - record `@0x103C96` `00 00 50 fc 05 01` (type 1 at `0x5FC50`) |
| record count (highest index any id can reach) | 37169 | 32730 |

Both records are type 8, tag 0; **only the payload words and the payload offset
differ**. The window set (`0x00CD0960`, four records, static data) contains
segments `0x5`, `0x8`, `0xFE000000` and `0xFE800000`; `0x8_09A08E00` maps to PA
`0x09A08E00`, `0x4_110C4000` matches nothing.

Group `0x76` index 0 is the byte `boot_init_dsp_drv_uart` reads through
`FUN_00BCCC92`/`FUN_00BCCCD0`/`FUN_00BCD466` (map A only, re-checked this session:
`0xBCCCE2 bl 0xBCD466`, and `0xBCD466` loads `[0x019CA35C]`). Block 0's empty group
is therefore the `[UART_DEBUG]: ... BACKUP READ ERROR` of E9219 §4; block 1 has the
byte.

### 2.3 The volume's own file-placement manifest [O]

Ten `0x90`-byte records at file `0x14D2D8` (the `\DmmCfg.bin` record quoted by
E9219 at `0x14D3F8` is the third one, so the table start is `0x14D3F8 - 2*0x90`).
Record layout: `+0x00 u32 addr_lo`, `+0x04 u32 space`, `+0x08 u32 limit_lo`,
`+0x0C u32 space`, `+0x10 u32 field`, `+0x14..+0x16` zero, `+0x17 u8 tail`,
`+0x18` NUL-terminated name in a `0x78`-byte slot.

| # | record | name at | value | limit | field | tail |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | `0x14D2D8` | `0x14D2F0` | `0x8_09108000` | `0x8_09138FFF` | 3 | `05` |
| 1 | `0x14D368` | `0x14D380` | `0x8_00100000` | `0x8_00107FFF` | 8 | `07` |
| 2 | `0x14D3F8` | `0x14D410` | `0x8_09A08E00` | `0x8_09A21DFF` | 8 | `05` |
| 3 | `0x14D488` | `0x14D4A0` | `0x8_08F80000` | `0x8_08FEDDCF` | 8 | `05` |
| 4 | `0x14D518` | `0x14D530` | `0x8_099E8E00` | `0x8_09A08DFF` | 8 | `05` |
| 5 | `0x14D5A8` | `0x14D5C0` | `0x8_00108000` | `0x8_00107FFF` | 8 | `81` |
| 6 | `0x14D638` | `0x14D650` | `0x8_09479000` | `0x8_09978FFF` | 2 | `05` |
| 7 | `0x14D6C8` | `0x14D6E0` | `0x8_09179000` | `0x8_09478FFF` | 8 | `05` |
| 8 | `0x14D758` | `0x14D770` | `0x8_08800000` | `0x8_08CFFFFF` | 2 | `05` |
| 9 | `0x14D7E8` | `0x14D800` | `0x8_08D00000` | `0x8_08D7FFFF` | 0x12 | `05` |

Names in order: `\bonobo.bin`, `\tomco.txt`, `\DmmCfg.bin`, `\OldAmtCL.bin`,
`\SysSound.bin`, `\cpapp-b.bin`, `\defdet.bin`, `\cpImg.dat`, `\psd.bin`,
`\lensfile.bin`.

Three facts follow:

1. The manifest is **entirely inside block 1** (its first byte is beyond block 0's
   `0xE4000` span) and no resource record in either block points into it
   (`cp_volume` scans all 819 directories; zero hits in `0x14C000..0x14E000`). It
   is a loader-side table, not a resource.
2. `\DmmCfg.bin`'s reservation `0x09A08E00..0x09A21DFF` is `0x19000` bytes, exactly
   the `0x00FA0183` value in both blocks, while the file is `0xABC4`. So
   `0xFA0183` is the reservation size of the `0xFA0182` blob, not its length.
3. Block 1's resource values agree with the manifest on both files that have a
   manifest record: `0xFA0182` = `0x8_09A08E00` = `\DmmCfg.bin`, `0xFA0191` =
   `0x8_09179000` = `\cpImg.dat`. Block 0's values are `0x4_10524000` and
   `0x4_110C4000`, in a space the manifest never mentions and no window covers.

**Correction to E9219 §5:** the quoted offsets `0x14D630` (`\cpapp-b.bin`) and
`0x14D6F0` (`\cpImg.dat`) are not record starts. `\cpapp-b.bin` starts at
`0x14D5A8` with its name at `0x14D5C0`, and `0x14D630` is `+0x88` inside that
record (8 zero bytes of the name slot). `\cpImg.dat` starts at `0x14D6C8` with its
name at `0x14D6E0`, and `0x14D6F0` is `+0x28` inside that record. The two offsets
that E9219 quotes correctly are `0x14D3F8` (`\DmmCfg.bin`) and `0x14D368`
(`\tomco.txt`). Both mistakes are pinned by
`tests/test_cp_volume.py::...test_documented_offsets_0e14d630_and_0e14d6f0_are_not_record_starts`.

---

## 3. Three captures are one live write cycle of block 0 [O]

The three `Backup.bin` copies in `run/fat/` differ in exactly three bytes plus the
two header words:

| pair | differing ranges | meaning |
| --- | --- | --- |
| `Backup.bin` vs `Backup-cho.bin` | `[0x20,0x21)`, `[0x4CE13,0x4CE14)` | checksum byte and one payload byte: `0x05` -> `0x0B` |
| `Backup.bin` vs `Backup.bak` | `[0x20,0x21)`, `[0x2C,0x2D)`, `[0xA7C3C,0xA7C3E)` | checksum, update counter `0x10F3` -> `0x10F4`, one 4-byte payload `0x0000022A` -> `0x00000022` |

The two changed payloads are real records of block 0:

* file `0x4CE13` is the 1-byte payload of directory page `0x51` (81, `{95, 3304}`),
  item `0x0F`: id `0x0051000F`;
* file `0xA7C3C` is the 4-byte payload of directory page 719 (`0x2CF`), item 2926:
  id `0x02CF0B6E` under the `id >> 16` indexing of `FUN_00BCD466`.

The record for `0x00FA0182` (`0x70364`) and the block-1 copy (`0x14FC34`) are
byte-identical in all three files, and block 1 is identical in all three.

Consequences [O/I]:

* Block 0 is the **live, writable** volume of this camera: the write API
  (`FUN_0055009C`/`FUN_00550234`) ran on it, incremented `+0x2C`, recomputed
  `+0x20`, and left the segment-4 record untouched. The captured `{0x110C4000, 4}`
  is therefore not an artefact of a stale or half-written capture [O for the
  bytes, I for the write-cycle reading of `+0x2C`/`+0x20`].
* Block 1 was never written in this capture (`+0x2C = 0`, checksum unchanged), yet
  it is the block whose values are internally consistent (§2.2, §2.3).

That combination is the crux of the boundary: the block the CP mounts (block 0) is
the fresh one, and the block that can resolve `0xFA0182` (block 1) is the one that
was not updated.

---

## 4. What cpapp actually does - no selection rule exists

### 4.1 `FUN_00551C50` - `Backup_init_cpapp` (`0x551C50`, 0xA6 B) [O]

```
0x551C50 push {r4,r6,r7,lr}; sub sp,#8
0x551C56 bl 0x00BCD2C0                    ; counters/lock init, always returns 0
0x551C5A..0x551C6A  if (r0) log;          ; logged, execution continues
0x551C6E mov.w r0,#0x04000000
0x551C72 bl 0x00551F48                    ; map A <- block at PA 0x04000000
0x551C76..0x551C86  if (r0) log
0x551C8A mov.w r0,#0x04000000 ; r1=0
0x551C90 bl 0x00BCD774                    ; next = base + round4k(+0x18 + +0x1C); require "BK4"
0x551C94 adds r0,#1 ; 0x551C96 beq 0x551CB8  ; return value == -1 -> skip map B
0x551C98 mov.w r0,#0x04000000
0x551C9C bl 0x00BCD804                    ; same arithmetic, as an address
0x551CA0 bl 0x00551FC0                    ; map B <- that block
0x551CB8 bl 0x00BCD868                    ; backup_process_start
0x551CD0 movw/movt r0,#0x011A70F0 ; blx 0x005F39E4
```

* Map A is always the block at the literal `0x04000000`; map B is always the block
  at `0x04000000 + span(block 0)`. **The two maps are positional.**
* The only condition is the `BK4` magic on the successor ("unconditionally" in
  E9219 §5 is imprecise): with a non-`BK4` successor, `FUN_00BCD774` returns `-1`,
  `0x551C96` branches over both `0x00BCD804` and `0x00551FC0`, and map B stays 0.
  Nothing logs a generation decision; nothing calls the register function with a
  second address.
* `cp_image_index query callers 0x551C50` finds no direct `bl`: the function is
  reached only through the init descriptor table at `0x00E91578`, whose entry at
  `0x00E91688` is `{0x00551C51, 0xFFFFFFFE}` (Thumb pointer + kind word). Its twin
  `FUN_00551D0C` (`"Backup_end_cpapp"` at `0x551D68`) is called once from ARM code
  at `0x00517850`.

### 4.2 The eight addresses named in the task [O]

| Address | What it is | Effect on block choice |
| --- | --- | --- |
| `0x551C50` | `Backup_init_cpapp` | mounts block 0 then the chained block; no arguments, no branch on any header word |
| `0x551F48` | register map A | validates `+0x0C == "BK4\0"` byte by byte, then `[0x019CA35C]=base`, `[0x019CA360]=base+0x100`, `[0x019CA364]=base+6*u32[base+0x10]`; returns `0`/`-1` |
| `0x551FBC` | the `"BK4\0"` literal (`42 4b 34 00`) | - |
| `0x551FC0` | register map B | byte-identical to `0x551F48` except the three targets `0x019CA368/36C/370` |
| `0xBCD2C0` | backup counters init | takes a lock (`0x011A7110`), zeroes 4 words at `0x01A7D7C8 + i*0x10000` and `0x2C` bytes at `0x019CA330`, releases; returns 0 unconditionally |
| `0xBCD774` | chain probe | mode 0: `next = base + round4k(+0x18 + +0x1C)`, accept iff `FUN_00551ED4(next) >= 4` (`BK4`), else `-1`. Mode 1: returns `u32[+0x18]+u32[+0x1C]` (no rounding, no base) - `0x552038` passes that size to `0x5FA164`, a data-cache invalidate by range (`DCIMVAC` loop at `0x6106FC`) |
| `0xBCD804` | chain address | `base + round4k(+0x18 + +0x1C)`; returns `0` when the two size words are `0xFFFFFFFF` |
| `0x5524B4` | `backup_process_start` | `0x5E2A60(0xB2)`; on `<= -1` logs `"backup_process_start"`. No block lookup in its own body |
| `0x5524F8` | `backup_process_end` | `0x559CB0(0x2A,0x3E,&local)`, `0x559190(0x003E0811,...)`, builds a `0x34`-byte header, `0xBCFBC4`, `0x558AC4`; logs `"backup_process_end"`. No block lookup in its own body |

Answers to the three questions:

1. **Generation/selection rule: none.** No instruction in `cpapp-b.bin` reads
   `+0x08` (only byte `+0x09`, as a RAM flag) or `+0x2C`; `+0x28` is read only by
   the write path as a protection test; `u32[+0x18]`/`u32[+0x1C]` are read only as
   sizes. The mount takes no arguments and has one call site (the init table).
2. **Both maps are always block 0 / the chained block**, subject only to the
   successor's `BK4` magic.
3. **Nothing copies block 1 over block 0 and nothing patches `0x04070364`:**
   the whole 17.9 MB image contains neither `0x040E4000` nor `0x04070364` as a
   literal (4-byte-aligned scan, 0 hits); the four xrefs to `0x019CA368` are the
   single writer (`0x551FC4`) plus three read-only accessors (`movw`/`movt` sites
   `0xBCD5AA`, `0xBCD656`, `0xBCD6E8`, i.e. functions `0xBCD5AA`, `0xBCD63E`,
   `0xBCD6CE`, all `ldr`/`ldrh`), so map B is never read as a stream to
   be copied; and the only code store into a block header is one byte at
   `[mapA+9]` (`0xBCD73E`, reached from command `0x30` of the dispatch table at
   `0x552038`). Record payloads *are* written through map A by the write API
   (`0x550234`), which is what §3 shows happening.

Limits: the backup write API (`0x55009C`/`0x550234`) *does* write a record payload
through map A, selected by resource id. It would rewrite the `0xFA0182` payload if
a caller passed that id with a new value; §3 shows a complete write cycle that did
not. That is a runtime-caller question, not a block-selection rule.

### 4.3 The AArch64 loaders still do not touch the volume [O, re-checked]

A 4-byte-aligned scan of `loader_spi.bin`, `mini_ldr.bin` and `DGU.bin_` finds none
of `0x04000000`, `0x040E4000`, `0x09A08E00`, `0x110C4000`, `0x00070364`,
`0x019CA35C`, `0x019CA368` and no `"BK4"`/`"DmmCfg"`/`"backup"` string. What the
loader does have is a boot-sequence step literally named **`Load LBkup`**
(`0xFE04D0B0` -> `0xFE04E658`): it checks a `"BKSB"` magic (`mov w10,#0x4b42;
movk w10,#0x4253`), then copies LBK record id **`0x510015`** (the first id of the
`LBK_LIST` string at file `0x94B0`) from an off-volume table into its own BSS at
`0xFE052A4C`. That is a different container (`BKSB`, not `BK4`), a different
destination, and the table content is produced by a stage that is not on this
volume ([U], unchanged from `A6700_CP_LOADER_STAGE.md` §4.1).

So: who places the `BK4` blocks at PA `0x04000000` on a real camera is still [U].
The AArch32 mount only ever agrees to use "whatever is at `0x04000000`".

---

## 5. Can stock block A ever produce the B-type record? No. [O]

The B-type record is `{lo=0x09A08E00, hi=8}`. Producing it from block A would need
one of:

1. a **writer** that copies block 1's payload over `0x04070364` or rewrites the
   record - none exists (§4.2/§4.3);
2. a **window for space 4** - the window table is image data with 230 read-only
   xrefs and no writer (E9219 §3.2), and space 4 appears in no window record and no
   placement-manifest record (every manifest space is `8`); neither `0x110C4000`
   nor `0x10524000` occurs as an aligned word in any of the eleven CP files (all
   eleven scanned, 0 hits each);
3. a **generation rule** that mounts block 1 as map A - no reader of `+0x08`,
   `+0x28` or `+0x2C` exists in the mount path (§4.1, §4.2);
4. a **different volume at `0x04000000`** - i.e. the input, not the code.

Only (4) is left. This is the plain answer to the task's question: **with the
captured `Backup.bin` and this `cpapp-b.bin`, block A cannot produce the B-type
record, by any code path.** The stock abort at `0xC0135E` (measured, `cp-run-046`)
is the correct consequence, not a simulator defect.

The strongest evidence for what the real input looks like is inside the capture:
block 1 is self-consistent with the volume's own placement manifest and has the
group-`0x76` byte that block 0 lacks. Either the real camera's `0x04000000`
content is a newer generation than the captured block 0, or the captured file is
the archive as written by the update path (block 0 = newest writable, block 1 =
the consistent overlay). The observation that cannot be made offline is the one
that decides it (§8, probe 1).

---

## 6. Minimal opt-in simulator contract [A]

Goal: reach the E9218 success state without editing `Backup.bin` and without any
host-side navigation, i.e. by declaring **which block of the captured file the
machine places at `0x04000000`**. Every byte stays from the capture; only the
placement is declared. This is a placeholder for the unobserved loader/AP step, not
a claim about it.

### 6.1 Option

```
cp-backup-slot = a | b | ring          (default: a)
```

| value | bytes placed at PA `0x04000000` | length | SHA-256 |
| --- | --- | --- | --- |
| `a` (stock, control) | `Backup.bin[0x000000:0x23DFD9]` (whole file) | `0x23DFD9` | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| `b` | `Backup.bin[0x0E4000:0x0E4000+0x15A000]`, last `0x27` bytes zero-filled | `0x15A000` | `c9887f456c511b9a3ed3e2008316aff091d7106250f479dba7471739d140d14a` |
| `ring` | the `b` image, then `Backup.bin[0x000000:0x000E4000]` at PA `0x0415A000` | `0x23E000` | `e78c7cce1cbd4b8861c65ebf14987182ffa08a88c012e52aff02cafe84ac6fd6` |

`python3 -m tools.research.cp_volume slot <Backup.bin> {a|b|ring} --out <file>`
writes exactly those bytes; `mount <Backup.bin> --slot ...` prints the maps the
mount would install.

The `0x27` zero bytes are the difference between block 1's declared span
`0x15A000` and its content in the capture (`0x159FD9`, ending on the last payload
byte). No record can address them, so the fill is inert; it must not be read as
captured data.

### 6.2 What each value installs [O for the model, A for the placement]

| value | map A (`0x019CA35C/360/364`) | map B (`0x019CA368/36C/370`) | `0xFA0182` |
| --- | --- | --- | --- |
| `a` | `0x04000000 / 0x04000100 / 0x04001432` (block 0) | `0x040E4000 / 0x040E4100 / 0x040E5432` (block 1) | `0x4_110C4000` -> no window -> `GetConfigData` `-1` |
| `b` | `0x04000000 / 0x04000100 / 0x04001432` (block 1 at the base) | **not installed** - `0x0415A000` is outside the placed image, `FUN_00BCD774` returns `-1`, `0x551C96` skips `FUN_00551FC0` | `0x8_09A08E00` -> PA `0x09A08E00` |
| `ring` | same as `b` (block 1) | `0x0415A000 / 0x0415A100 / 0x0415B432` (block 0) | `0x8_09A08E00` -> PA `0x09A08E00` |

`ring` is the preferred variant: it keeps map B populated (the backup read/write
API has map-B accessors at `0x00BCD5AA`/`0x00BCD63E`/`0x00BCD6CE`) and its total
extent `0x23E000` is exactly what the stock file occupies. It is also the only
one of the three that uses block 1's own chain arithmetic literally: block 1 says
its successor is `+0x15A000`, and at `+0x15A000` the ring puts block 0.

`b` exists because it is the smaller declaration (one 1.4 MB slice, no assumption
about where block 0 goes) and because it measures whether the boot path ever reads
map B. If `b` faults where `ring` does not, map B is live during INIT1 - a useful
negative result.

### 6.3 Second declared input: the placement manifest [A]

`0xFA0182` resolving to `0x8_09A08E00` is not enough; `DmmCfg.bin` must be at PA
`0x09A08E00` (E9218 `cp-run-044`: without it the parser reads zeros, cursor
`0x550`, registry 0). The faithful declaration for that is the volume's own
manifest, not a constant:

```
cp-placement = off | on                 (default: off)
```

With `on`, for each manifest record of the loaded map-A block whose name matches a
host file supplied to the machine, copy the file to `space:offset` through the same
window arithmetic (`8_xxxxxxxx -> 0x09A08E00` etc.), up to the record's reserved
span (`limit - address + 1`). For the captured file that places `DmmCfg.bin`
(`0xABC4` of its `0x19000` reservation) at `0x09A08E00` and `cpImg.dat` at
`0x09179000`, both from the manifest, with no invented address. Names without a
supplied file are skipped, never zero-filled.

The existing `cp-preload=0x09A08E00=...` remains the diagnostic equivalent; the
difference is only that `cp-placement` derives the address from the volume.

### 6.4 Acceptance, controls, and what is *not* claimed

Acceptance (observer-free, one run per value):

| run | input | expected |
| --- | --- | --- |
| control `slot=a` (default) | stock `Backup.bin`, no placement | PC `0xC0135E`, `[0x019D8070]=0` - must reproduce `cp-run-046` |
| `slot=a` + `cp-placement=on` | stock blocks, `DmmCfg.bin` at `0x09A08E00` from the manifest | still PC `0xC0135E`, registry 0 - reproduces `cp-run-041` (proves the block choice, not the preload, is decisive) |
| `slot=b` + `cp-placement=on` | block 1 at the base, `DmmCfg.bin` at `0x09A08E00` | `[0x019D8074]=0x09A08E00`, `[0x019D8078]=0xABC4`, `[0x019D8070]!=0`, `[0x023A3D00][0]!=0`, no `UNMAPPED` |
| `slot=ring` + `cp-placement=on` | ring layout | same as `slot=b`, plus `[0x019CA368]=0x0415A000` |
| `slot=ring` without `cp-placement` | ring layout, no `DmmCfg` | `[0x019D8074]=0x09A08E00`, cursor `0x550`, registry 0 - reproduces `cp-run-044` |

The last row is the check that the placement, not the slot, supplies the bytes;
the second row is the check that the slot, not the placement, selects the record.
[E9220](../evidence/9220-a6700-cp-next-device-boundary.md) already shows the
constructed init path reaching `tsk_init` entry `0x94` and idling with map B
populated; the rows above add the block-selection dimension to that result.

Not claimed: that a real camera uses `ring` or `b`; that the loader selects a
block; that the segment-4 values are wrong. The option is a declared stand-in for
an unobserved input, and the stock default must stay `a` so the failure remains
reproducible. **No machine option was added in this change** - this section is the
specification for the C change, which needs its own receipt.

---

## 7. Tool and tests

`tools/research/cp_volume.py` (read-only, no QEMU, no C):

* `parse_header` / `Block` - header words, directory (6-byte entries), record
  array, `round4k` chain; the record-array extent is derived from the directory
  (`max(first+count)`) and every payload must lie past it, so a damaged table
  raises instead of yielding records read out of payload bytes;
* `Block.lookup(id)` - `FUN_00bcd466` -> `FUN_00bcd4fc` -> `FUN_00bcd530`
  including the type `0x00`/`0xFF` indirection and the type-8 64-bit value;
* `resolve_value` - the four `0x00CD0960` windows, `src <= value < src+len`, high
  word must be zero;
* `Volume.placement_records` - the `0x90`-stride manifest at `0x14D2D8`,
  fail-closed on the first record that does not validate;
* `mount_plan(volume, slot)` - the `0x551C50` model (map A at the base, map B only
  when the successor is `BK4`);
* CLI `summary`, `header`, `placement`, `lookup`, `mount`, `slot`.

`tests/test_cp_volume.py` - 28 tests: constructed fixtures for the grammar, the
indirect type, the chain, the slots and every reject path, plus real-file pins for
the header words, the exact directory/record/payload bytes at `0x6DC`/`0x20362`/
`0x70364`/`0xE46DC`/`0x110512`/`0x14FC34`, the placement table (all ten records),
the `0x14D630`/`0x14D6F0` correction, the three slot identities and the one-write
cycle of §3. The real-file class skips when `artifacts/a6700-boot/run/fat` is
absent.

```sh
python3 -m tools.research.cp_volume summary   artifacts/a6700-boot/run/fat/Backup.bin
python3 -m tools.research.cp_volume header    artifacts/a6700-boot/run/fat/Backup.bin
python3 -m tools.research.cp_volume placement artifacts/a6700-boot/run/fat/Backup.bin
python3 -m tools.research.cp_volume lookup    artifacts/a6700-boot/run/fat/Backup.bin 0xFA0182
python3 -m tools.research.cp_volume mount     artifacts/a6700-boot/run/fat/Backup.bin --slot ring
python3 -m tools.research.cp_volume slot      artifacts/a6700-boot/run/fat/Backup.bin ring --out /tmp/ring.bin
python3 -m unittest tests.test_cp_volume -v
```

---

## 8. Unknowns and the next probe

1. **Which block is at PA `0x04000000` on a real camera?** [U]. The decision is
   outside cpapp and outside the three AArch64 loader images (which only know the
   `BKSB`/`0x510015` step). Cheapest offline next step: implement §6.1/§6.3 and run
   the five acceptance rows observer-free; `ring` vs `b` also tells whether map B
   is read during INIT1.
2. **Semantics of `+0x08` (byte `+0x08`), `+0x14`, `+0x20`, `+0x24`, `+0x2C`,
   `+0x3C`** [U]. `+0x20` tracks writes and `+0x2C` increments once per write cycle
   [I]; `+0x08`'s bit 0 differs between the blocks and has no reader.
3. **The manifest's `field`/tail bytes** (`8`, `2`, `3`, `0x12`, `0x81`) [U]; only
   the two 64-bit halves are corroborated by resource values.
4. **`cpapp-b.bin`'s own generation.** All of the above assumes the captured
   cpapp is the build that ran with this volume. If a camera's cpapp had a space-4
   window, block 0 would resolve - but the shipped window table is static data
   with no writer, so that variant cannot exist without a different image.
5. **CP-side probe (read-only, only if ever authorized):** at the first read of
   `0x04000000` by `BACKUP_INIT`, dump `0x04000000..+0x1400`, `0x04000028`,
   `0x0400002C` and `0x04070364` from the CP's own DRAM (a CP-side debug session or
   a future CP dump - not an AP `/dev/mem` scan), and compare with both captured
   headers. One such dump decides between "block 1 is at the base" and "the capture
   is the archive".

## 9. Corrections and receipts

Corrections to earlier records:

* E9219 §5: `0x551C50` does **not** install map B unconditionally - map B is
  skipped when `FUN_00BCD774` returns `-1` (`0x551C94/0x551C96`).
* E9219 §5: the placement records quoted at `0x14D630` and `0x14D6F0` are not
  record starts; they are `0x14D5A8` (`\cpapp-b.bin`) and `0x14D6C8` (`\cpImg.dat`).
* E9219 §7 ("the captured block-0 record disagrees with its own placement table; a
  camera `Backup.bin` would settle whether the captured file is a stale
  generation"): the three captures in `run/fat` settle half of it - block 0 is the
  live, written block (§3), so the disagreement is not a capture artefact.
* E9217/E9219's "the loader selection rule is the next place to look" is answered
  for **cpapp**: there is no such rule in cpapp; the choice is input-side.

Static receipts (this session, `artifacts/a6700-boot/analysis/cp-backup/measure.txt`):

```sh
python3 -m tools.research.cp_volume summary|header|placement|lookup|mount|slot ...
~/qemu-a6700-build/venv/bin/python dis_thumb.py 0x551C50 0xC0        # and the other seven
~/qemu-a6700-build/venv/bin/python dis_a64.py  0xFE04E658 0x60       # Load LBkup
python3 -m tools.research.cp_image_index artifacts/a6700-boot/cp-fw/cpapp-b.bin \
        --base 0x108000 query xref 0x019CA35C                        # 11 sites, same as E9219
python3 -m unittest tests.test_cp_volume -v
```

Runtime receipts cited (measured by the session owner, not re-run here): `cp-run-041`
stock map + preload, `cp-run-044` patched map without payload, `cp-run-046` stock
baseline with the exception at `0xC0135E`, `cp-run-042/043` the constructed success.
