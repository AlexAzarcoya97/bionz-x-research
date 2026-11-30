# E9232 - A6700 CP unit-config record contract (`/cp/DmmCfg.bin`)

Date: 2026-11-30. Static analysis only: Ghidra (`/cp/cpapp-b.bin` in the shared project,
read-only) plus an independent capstone decode of the same bytes. No camera, USB, SD,
`/dev/mem` access and no QEMU run here. Follows `E9217`; `E9218` is the runtime record
quoted in §9, and [9231-a6700-cp-resource-contract.md](9231-a6700-cp-resource-contract.md) covers
the resolver/window/loader side of the same pipeline. Map frontier: `F13`.

Inputs:

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 | `61b7fe5c…3559` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` (`nflasha8:/DmmCfg.bin`) | 43,972 | `c1d7f0aa…65cd` |

Both are git-ignored captures; the analysis receipts are under
`artifacts/a6700-boot/analysis/cp-unit-config/`. Image addressing is flat:
**Ghidra/guest VA = file offset + `0x00108000`**.

Labels: **[O]** observed in bytes/disassembly, **[I]** inference, **[A]** assumption, **[U]**
unknown. A claim that the firmware *stops* or *panics* is static here: every "fatal" below
is an instruction sequence ending in `UDF`, not a guest observation. §9 quotes a separate
session's runtime receipt and marks which of its inputs are constructed.

## 1. One sequential stream, three readers

The configuration is a single flat byte stream. `FUN_00591F04` (VA `0x00591F04`,
`dmm_module_GetConfigData`, reached through the 4-byte veneer at `0x00BFE4E6`) resolves the
resource and copies **the next `len` bytes** of it:

```text
u64 addr = FUN_00BCCEDA(0x00FA0182)            ; 0x00591F18, type-8 resource entry
for i in 0..3:                                  ; 0x00591F2A..0x00591F4E
    win = &DAT_00CD0960 + i*0x20                ; {base u64, offset u64, extent u64, ...}
    if addr - win.base < win.extent: found      ; 0x00591F2E..0x00591F46
off = (addr - win.base) + win.offset            ; 0x00591F5A..0x00591F64, must fit 32 bits
r   = FUN_005F278C(off)                         ; 0x00591F7E, 0 when unmapped
if r == 0:              return -1               ; 0x00591F8E
if r == dst:            cursor(0x019D8078) = 0  ; 0x00591F90, rewind idiom, no copy
else:                   memcpy(dst, r+cursor, len); cursor += len
return 0
```

Consequences that matter for the record contract:

- **[O]** The cursor is one global (`_DAT_019D8078`); nothing resets it between the
  consumers, so the stream is consumed strictly front to back by the boot's init path.
- **[O]** A failure returns non-zero and leaves `_DAT_019D8074 = 0`. The caller
  `FUN_00BFFA2E` returns `-1` and `FUN_00C02BEE` is never reached, which is exactly the
  `E9217` boundary (`0x019D8070 == 0`).
- **[O]** The resource id `0x00FA0182` is `s_FW__TDL_o2i_align_rightend___o2i_00fa0164 +
  0x1e`, i.e. a 32-bit key that happens to point inside a format string. It is an opaque
  resource key, not the address of the blob. **[U]** what the loaded type-8 entry resolves
  to; the scaffold does not have the table (`E9217` §1.5).

Reader order in the `INIT1` path:

| Order | Function | Reads | Leaves cursor at |
| --- | --- | --- | --- |
| 1 | `FUN_00C00FA8` (`0x00C00FA8`) | `0x50` blocks + `0x14` entries | after the stage-B sentinel block |
| 2 | `FUN_00C02BEE` (`0x00C02BEE`) | `8`-byte groups + `4`-byte members | after the group sentinel |
| 3 | `0x00C02C58` (`BL` into the veneer body at `0x00BFE4EA`) | one `0x2C`-byte trailer into `0x01A69824` | end of stream |

**[O]** Step 2 runs only when `FUN_00BFFA2E` returns 0 after the parser (`0x00C01BA0: bl
0x00BFFA2E`, then `0x00C01BA4: cbz r0 → 0x00C01BB0: bl 0x00C02BEE`), and step 3 is the
terminating group's tail call. `DmmCfg.bin` is byte-exactly these three sections (§8), which
is the strongest available evidence that the captured file is the payload shape this
contract describes — the remaining gap is only which runtime address the loader gives it.

## 2. `0x50` block record

Copied by `0x00C00FEE..0x00C0102A` (stage A) and `0x00C010CC..0x00C01116` (stage B):
`+0x04`, `+0x06`, `+0x08`, `+0x0C` come from the stack buffer and `buf+0x10..+0x4F`
(0x40 bytes, three `LDM`/`STM` groups of 5, 5 and 6 words) goes to `dest+0x10`.

| Offset | Type | Meaning | Evidence |
| --- | --- | --- | --- |
| `+0x00` | u32 | entry-array pointer. The parser overwrites it with its own value (`0x00C01036` stage A, `0x00C01124` stage B), and writes `0` for a sentinel block (`0x00C010AE`, `0x00C012A8`). An on-disk block carries `0`. | [O] |
| `+0x04` | u16 | copied verbatim, no reader in the analysed functions | [O] copy, [U] meaning |
| `+0x06` | u16 | copied verbatim; `0x0001` in the final stage-B block of `DmmCfg.bin`, else `0` | [O] copy, [U] meaning |
| `+0x08` | u32 | stage marker. `0xFFFFFFFF` ends the current stage (`0x00C0102E`, `0x00C0111A`); in stage B it is also the continuation id used by `FUN_00C00CA8` | [O] |
| `+0x0C` | u32 | stage-B block ordinal, `<= 0x400` (`0x00C0112C`) | [O] |
| `+0x10` | 64 B | payload, copied verbatim. In `DmmCfg.bin` a per-block byte array, usually one repeated value (`0x01` ×64 in 116 of 176 blocks), sparsely set in the rest | [O] bytes, [I] "per-block attribute array", [U] consumer |
| `+0x38` | u32 | inside the payload; read only for the **default** slot table by `FUN_00C00F5A` (`0x00C00F8E: ldr r0,[r0,#0x38]`), never for a parsed block | [O] |

Stage-A blocks live at `0x023A3C60` (two slots, `E9217` measured `[0x023A3D00]` as the
stage-B base), stage-B blocks at `0x023A3D00` (`0x400` × `0x50` = `0x14000` bytes, ending
at `0x023B7CFF`).

## 3. `0x14` entry record

| Offset | Type | Meaning | Evidence |
| --- | --- | --- | --- |
| `+0x00` | u32 | key. In the extent list of `DmmCfg.bin` it is a physical base address; the consumer copies it to `node+0x10` (`0x00BFFC52`) | [O] copied, [I] base/key |
| `+0x04` | u16 | attr low half (`0x0014` for the extent entries) | [O] `0x00BFFC44` reads `+0x06` only, [U] `+0x04` reader |
| `+0x06` | u16 | attr high half; the consumer tests `== 5` to index the unit table at `0x016B2E28` (`0x00BFFC7C..0x00BFFC96`), and stores it in `node+0x0C` | [O] |
| `+0x08` | u32 | **unit / extent id**. `0xFFFFFFFF` terminates the block's entry list (`0x00C01070`, `0x00C01274`). Otherwise it must be `<= 0x8FF` or the parser panics (`0x00C01042` stage A, `0x00C0118C` stage B) | [O] |
| `+0x0C` | u32 | size/extent; copied to `node+0x14` (`0x00BFFC58`) | [O] copied, [I] size |
| `+0x10` | u32 | flags; bit 30 (`0x40000000`) feeds the flagged array, bit 27 (`0x08000000`) the word at `0x0257B784`; copied to `node+0x04` (`0x00BFFC5C`) | [O] |

The `0x8FF` bound matches the reader tables: `0x900` is exactly the length of the
per-unit count array (`0x0257A502`, `0x900` × u16, cleared by `memset(…, 0x1200)` at
`0x00C00FC8`) and of the per-unit list table (`0x023B7D00`, `0x900` × `0x320`).

In `DmmCfg.bin` the stage-A entries are a memory-extent list
`{base, attr=0x00080014, id, size, flags=1}` and `+0x06` is `5` for the entry at
`0x00F0` — the only entry in the file that the consumer's `attr_hi == 5` path can match
**[O]**.

## 4. Parser control flow (`FUN_00C00FA8`, `0x00C00FA8`..`0x00C012D0`)

```text
memset(buf, 0, 0x50)                    0x00C00FB8   FUN_00612934
memset(0x0257A502, 0, 0x1200)           0x00C00FC8   unit count array
r9 = 0x0257B7A4  (entry cursor A)       0x00C00FD4
r10 = 0x023A3C60 (block cursor A)       0x00C00FEA
r8 = 0   (shared block+entry counter)   0x00C00FDC
idx = 0
# --- stage A -------------------------------------------------------------
loop:
  if idx + 1 >= 3:     PANIC           0x00C0107C..0x00C01086
  if GetConfigData(buf, 0x50) != 0: return -1        0x00C0108E..0x00C01096
  dest = 0x023A3C60 + idx*0x50                      0x00C00FF2..0x00C00FFC
  dest[+4,+6,+8,+0xC] = buf[...] ; dest[+0x10..] = buf[+0x10..]
  if dest[+8] == 0xFFFFFFFF: goto stage_b           0x00C0102E..0x00C01034
  dest[+0] = r9 ; r10 += 0x50 ; r8 += 1 ; idx += 1  0x00C01036..0x00C0103E
  do:
    if r8 > 0x40:      PANIC          0x00C01054..0x00C0105A
    if GetConfigData(r9, 0x14) != 0: return -1       0x00C01062..0x00C01068
    v = entry[+8]                     0x00C0106C
    if v == 0xFFFFFFFF: r9 += 0x14 ; goto loop       0x00C01072..0x00C0107C
    if v > 0x8FF:      PANIC          0x00C01042..0x00C01048
    r9 += 0x14 ; r8 += 1                             0x00C0104C..0x00C01050
  forever
# --- stage B -------------------------------------------------------------
stage_b:
  store 0 in the sentinel stage-A block (+0)          0x00C010AE
  0x019D7E0C = 0 ; 0x019D7E10 = 0 ; r10 = 0x0257BCA4 0x00C010B0..0x00C010C4
  destA = 0x023A3D00 ; idx = 0 ; r9 = 0 ; r8 = buf    0x00C010BC..0x00C010CA
loop_b:
  if idx + 1 > 0x400:  PANIC           0x00C01288..0x00C01292
  if GetConfigData(buf, 0x50) != 0: return -1        0x00C0129A..0x00C012A4
  dest = 0x023A3D00 + idx*0x50                      0x00C010D0..0x00C010E0
  copy header + payload as in stage A
  if dest[+8] == 0xFFFFFFFF: dest[+0] = 0 ; return 0 0x00C0111A..0x00C01120, 0x00C012A6
  dest[+0] = r10 ; fc = dest[+0xC]                  0x00C01124..0x00C01128
  if fc > 0x400:  PANIC               0x00C0112C..0x00C01130
  0x02579D00[fc] = idx (u16)                         0x00C01154
  r8 = 1
  do:
    if r9 + r8 > 0xC00:  PANIC        0x00C0124E..0x00C01258
    if r8 > 0x260:       PANIC        0x00C0125C..0x00C01262
    if GetConfigData(r10, 0x14) != 0: return -1      0x00C0126A..0x00C0126E
    v = entry[+8]                     0x00C01270
    if v == 0xFFFFFFFF: r10 += 0x14 ; r9 += r8 ; goto loop_b   0x00C0127A..0x00C0128A
    if v >= 0x900:      PANIC         0x00C0118C..0x00C01190
    c = 0x0257A502[v] ; if c > 0xC7: PANIC           0x00C01192..0x00C011A0
    0x023B7D00[v*0x320 + c*4] = idx                   0x00C011A2..0x00C011B4
    if c == 0: 0x0257A502[v] = 1                      0x00C0123E..0x00C01248
    elif list[v][c-1] != idx: 0x0257A502[v] = c+1     0x00C011C2..0x00C011D0
    if 0x019D7E0C > 0x1F: PANIC      0x00C011DA..0x00C011DE
    if entry[+0x10] & 0x40000000:
        0x0257B704[0x019D7E0C] = v ; 0x019D7E0C += 1  0x00C011EA..0x00C01204
        if 0x019D7E10 > 7: PANIC    0x00C01206..0x00C0120A
        if entry[+0x10] & 0x08000000: *(u32*)0x0257B784 = 0x019D7E10  0x00C0120C..0x00C01218
        0x019D7E10 += 1              0x00C01230..0x00C01232
    r8 += 1 ; r10 += 0x14             0x00C01234..0x00C01238
  forever
exit:                                    0x00C012AC..0x00C012C8
  _DAT_019D7E04 = r11 (= 0x023A3C60 on the success paths)
  _DAT_019D7E08 = 0x023A3D00
  return r0   (0 when a sentinel block ended the stage, else the GetConfigData result)
```

Notes:

- **[O]** Stage A therefore allows at most **two block records**, and the second one (or
  the first) must carry `+0x08 == 0xFFFFFFFF`; a third read panics. That exactly spans
  `0x023A3C60 + 2 × 0x50 = 0x023A3D00`, the stage-B base.
- **[O]** The stage-A counter is shared between blocks and entries: `r8 =
  non-terminator blocks + non-terminator entries`, tested against `0x40` before every
  entry read, so the *terminator record* itself is the read that panics when the budget is
  exhausted (max 63 entries plus one terminator, or 1 block + 62 entries, ...).
- **[O]** Stage B counts `r9 += (1 + entries)` per block against `0xC00`, and
  `(1 + entries)` against `0x260` per block; the `+1` is the block record itself.
- **[O]** Every panic is `BL FUN_00C00E4C` → OSAL log record type `0x0E` on queue
  `0x008F0139`, then `UDF #0xFE` (non-returning). There is no silent truncation anywhere.
- **[I]** On a `GetConfigData` failure the same epilogue stores whatever `r11` holds
  (the stage-A base, a block index, or 0 for the very first call) into `_DAT_019D7E04`.
  The caller returns `-1` before dereferencing it, so the value is latent, not benign by
  design.

## 5. Limits and sentinels

| Limit | Value | Check | Fatal |
| --- | --- | --- | --- |
| stage-A block reads | 2 | `idx+1 >= 3` @ `0x00C01080` | yes |
| stage-A counter (blocks + entries) | `0x40` | `r8 > 0x40` @ `0x00C01054` | yes |
| entry terminator | `+0x08 == 0xFFFFFFFF` | `0x00C01070`, `0x00C01274` | no (ends list) |
| unit id | `<= 0x8FF` | `0x00C01042`, `0x00C0118C` | yes |
| stage-B block reads | `0x400` | `idx+1 > 0x400` @ `0x00C0128C` | yes |
| stage-B block `+0x0C` | `<= 0x400` | `0x00C0112C` | yes |
| stage-B per-block counter | `<= 0x260` | `0x00C0125C` | yes |
| stage-B total counter | `<= 0xC00` | `0x00C01252` | yes |
| blocks per unit | `<= 0xC7` (200 slots) | `0x00C0119E` | yes |
| flagged entries (bit 30) | 8 (`C2 > 7`) | `0x00C01208` | yes |
| flagged array guard | `C1 > 0x1F` | `0x00C011DC` | yes, but unreachable behind the 8-entry cap |
| block sentinel | `+0x08 == 0xFFFFFFFF` | `0x00C0102E`, `0x00C0111A` | no (ends stage) |

## 6. Destination tables

| Address | Size | Written by | Contents |
| --- | --- | --- | --- |
| `0x023A3C60` | 2 × `0x50` | parser stage A | stage-A blocks, `+0x00` = entry pointer |
| `0x023A3D00` | `0x400` × `0x50` | parser stage B | stage-B blocks, `+0x00` = entry pointer |
| `0x0257B7A4` | 64 × `0x14` | parser stage A | stage-A entries *and* terminators, contiguous |
| `0x0257BCA4` | `0xC00` × `0x14` | parser stage B | stage-B entries *and* terminators, contiguous |
| `0x0257A502` | `0x900` × u16 | parser (cleared first) | per-unit count |
| `0x023B7D00` | `0x900` × `0x320` | parser | per-unit list of 200 block ordinals |
| `0x02579D00` | `0x401` × u16 | parser | block `+0x0C` → parser block index |
| `0x0257B704` | `0x20` × u32 | parser | flagged unit ids |
| `0x0257B784` | u32 | parser | last bit-27 index |
| `0x019D7E04` / `0x019D7E08` | u32 | parser | `0x023A3C60` / `0x023A3D00` (accessors `FUN_00C012D2`, `FUN_00C012DE`) |
| `0x025B6A68` | `0x400` × 8 | `FUN_00C02BEE` | group records `{id, member-list pointer}` |
| `0x025B8A68` | `0xC00` × 4 | `FUN_00C02BEE` | member ids |
| `0x019D8070` | u32 | `FUN_00C02BEE` @ `0x00C02C64` | registry base = `0x025B6A68`; read by `FUN_00C02C6E` |
| `0x01A69824` | `0x2C` | trailer read @ `0x00C02C58` | build string |

**[O]** The stage-A/B entry areas are consumed with a 0x14 stride, terminators included
(`0x00C01078`, `0x00C0127E`), so a block's entries are contiguous and a block's `+0x00`
pointer is `0x0257B7A4`/`0x0257BCA4` plus the number of records already read.

**[O]** Before the parser runs, the caller `FUN_00BFFA2E(mode, base = 0x022A32E0)` builds a
*default* slot table: 1408 slots × `0x50` = `0x1B800` bytes at `base`, each a
`memcpy(slot, 0x00CE1470, 0x50)` of the in-image template (zeros with `-1` at `+0x2C`,
`+0x38`, `+0x3C`) with the u16 slot index written at `+0x00` (`0x00BFFB76..0x00BFFB82`),
then registered by `FUN_00C00F5A` in the pointer table at `base+0x1B818` and the parallel
word table at `base+0x1CE18` (index = `slot+0x00 - 1`, cap 1408). This default table is
*not* the parsed configuration; it is the "no data" fallback and the reason the parser's
reserved destinations differ from the slot table.

## 7. Downstream use (what the fields mean)

- **[O]** `FUN_00BFFA2E` walks **stage-A block 0** (`FUN_00C012D2()` → `0x019D7E04`,
  `0x00BFFC10`) and turns each entry into a registry node: `node+0x04 = entry[+0x10]`,
  `node+0x0C = entry[+0x06]`, `node+0x10 = entry[+0x00]`, `node+0x14 = entry[+0x0C]`,
  `node+0x24 = entry[+0x08]`, `node+0x3C = sequence`; entries with `entry[+0x06] == 5`
  also record `node id - 1` in `0x016B2E28` (a 64-halfword table pre-filled by
  `FUN_00612924(0x016B2E28, 0x80, 0xFF)` at `0x00BFFC1C`). The loop
  is `do { … } while (next[+0x08] != 0xFFFFFFFF)` via the look-ahead at `r6+0xC`
  (`0x00BFFCA0`).
- **[O]** `FUN_00C00CA8(id)` resolves an id to a stage-B block through
  `FUN_00C0132A(id)` (count table `0x0257A502`) and `FUN_00C012EA(id, n)` (list table
  `0x023B7D00`), then looks for a record with `+0x08 == id` inside the block and continues
  with the block's own `+0x08` as the next id — i.e. **block `+0x08` is a continuation /
  parent id in stage B**, not just a marker. `FUN_00C009E4` does the same with the payload
  byte at `+0x10 + param2` (`0x00C009E4`), which is the only place a block payload byte is
  read.
- **[O]** `FUN_00C02BEE` reads `{u32 group id, u32 slots}` records (8 B) and stores a
  pointer to the member array in the second word; member ids are 4 B each until
  `0xFFFFFFFF`; caps `0x400` groups and `0xC00` members. Its terminating group also reads
  the `0x2C`-byte trailer.
- **[I]** Field naming in §3 follows this consumer (`key`/`base`, `attr`, `unit`,
  `size`, `flags`); the parser itself only tests `+0x08`, `+0x0C` and `+0x10`.

## 8. `DmmCfg.bin` compared with the contract

`artifacts/a6700-boot/cp-fw/DmmCfg.bin` (43,972 B, `c1d7f0aa…65cd`) parses **cleanly and
completely** with the model in `tools/research/cp_unit_config.py`, and rebuilding the file
from the parsed records is byte-exact:

| Region | Bytes | Decodes as |
| --- | --- | --- |
| `0x0000`..`0x004F` | `0x50` | stage-A block 0: `+0x08 = 0`, `+0x10 = 0x00000100` (payload) |
| `0x0050`..`0x012B` | 11 × `0x14` | extent entries (below) |
| `0x012C`..`0x013F` | `0x14` | stage-A entry terminator `{0, 0, -1, -1, 1}` |
| `0x0140`..`0x018F` | `0x50` | stage-A sentinel block, `+0x08 = -1` |
| `0x0190`..`0x95AF` | 176 × (`0x50` + entries) | stage B: 176 blocks `+0x0C = 1..0xB0`, 1016 entries, 1192 counter slots |
| `0x95B0`..`0x95FF` | `0x50` | stage-B sentinel block, `+0x08 = -1`, `+0x06 = 1` |
| `0x9600`..`0xAB97` | 345 × (8 + 4 + 4) + 8 | 345 group records, each with exactly one member, sentinel at `0xAB90` |
| `0xAB98`..`0xABC3` | `0x2C` | `for ilc8g8g26m-ipsxcp    2025/01/16 15:20:57` |

The third section is *not* a `0x10`-stride table: it is the `8`-byte group record plus a
`4`-byte member list of `FUN_00C02BEE` (§1, §7), and because every group in this file has
exactly one member, the shape `{id, 0, member, -1}` repeats at a `0x10` stride. The
`0x2C` trailer is the extra read at `0x00C02C58`. That is why the measured cursor reaches
exactly `0xABC4` (§9) while the `0x50`/`0x14` walk alone stops at `0x9600`.

The extent list (stage A, `{base, attr, id, size, flags}`) **[O]**:

| # | base | attr | id | size | flags |
| --- | --- | --- | --- | --- | --- |
| 0 | `0x10000000` | `0x00080014` | `0x01F` | `0x04200000` | `0x1` |
| 1 | `0x14200000` | `0x00080014` | `0x00F` | `0x04B00000` | `0x1` |
| 2 | `0x18D00000` | `0x00080014` | `0x020` | `0x02B00000` | `0x1` |
| 3 | `0x1B800000` | `0x00080014` | `0x021` | `0x06300000` | `0x1` |
| 4 | `0x21B00000` | `0x00080014` | `0x2CE` | `0x00100000` | `0x1` |
| 5 | `0x21C00000` | `0x00080014` | `0x031` | `0x18300000` | `0x1` |
| 6 | `0x39F00000` | `0x00080014` | `0x022` | `0x06000000` | `0x1` |
| 7 | `0x3FF00000` | `0x00080014` | `0x2CF` | `0x00100000` | `0x1` |
| 8 | `0x00000000` | `0x00050014` | `0x00E` | `0x40000000` | `0x2` |
| 9 | `0xFE000000` | `0x00000011` | `0x00C` | `0x00500000` | `0x10000` |
| 10 | `0xFE800000` | `0x00000011` | `0x392` | `0x00500000` | `0x10000` |

Rows 9 and 10 are the two identity windows the resolver in §1 uses
(`{0xFE000000 → +0x500000}`, `{0xFE800000 → +0x500000}`); rows 0..8 lie inside the DRAM
windows of `tomco.txt`'s physical `memcfg` (`0x09000000..0x10000000`,
`0x1B800000..0x40000000`, `0x80000000`), i.e. CP-local physical addresses **[I]** (row 8's
`size 0x40000000` and `flags 2` are not decoded). Entry 8 has `attr_hi == 5`, the only `5`
in the file. This list matches the independent decode in
`artifacts/a6700-boot/analysis/cp-dmm-9061003c-contract.md` §"extent list", so the field
assignment {`+0x00` base, `+0x04/+0x06` attr, `+0x08` id, `+0x0C` size, `+0x10` flag} is
confirmed twice.

Findings and their grade:

- **[O]** The file is a valid payload for `FUN_00C00FA8` + `FUN_00C02BEE` + the `0x2C`
  trailer with no bound violated, and the three sections tile the file exactly (parser
  cursor `0x9600`, group cursor `0xAB98`, trailer end `0xABC4` = file size).
- **[O]** Stage-B blocks use the `unit id → block ordinal` table: 356 distinct unit ids,
  1..4 blocks per unit (334 units with one block, 17 with two, 1 with three, 4 with four).
- **[O]** No entry in the file sets flags bit 30, so the flagged array (`0x0257B704`..
  `0x0257B783`) and the bit-27 word at `0x0257B784` stay untouched by this file — the flag
  path is implemented but unexercised by this capture.
- **[O]** Stage-B terminator entries come in two flag variants (`0x0000010F` ×155 and
  `0x00010000` ×21); only `+0x08` is tested, so both are accepted.
- **[O]** The eleven stage-A `+0x08` values and the terminator/sentinel offsets were
  re-read on a running guest (§9): `0x1F, 0x0F, 0x20, 0x21, 0x2CE, 0x31, 0x22, 0x2CF,
  0x0E, 0x0C, 0x392`, `-1` at `0x12C`, sentinel block at `0x140`.
- **[I]** `DmmCfg.bin` *is* the unit/group configuration payload of this contract family,
  not merely a look-alike: the record shapes, the sentinel placement, the 176/1016 counts
  inside all four bounds and the exact three-section tiling leave no other reading of the
  bytes. §9 closes this on a running guest for the parser and the group reader.
- **[U]** Whether the **stock** CP loader places this file at the address the type-8 entry
  for `0x00FA0182` resolves to. §9 supplied it there by hand (a patched `Backup.bin`
  payload plus a preload, marked `[A]`); nothing yet shows the unmodified loader doing it,
  and the shipped window table has no segment-4 entry.
- **[A]** The failing input `E9217` needs is *a* stream of this shape; supplying this file
  at the resolved address is an assumption to be tested, not a verified input.

The AP-side `nflasha2:/DmmCfg.bin` (66,772 B, `c71128d9…4982`) is a different file with a
parallel extent list (`cp-dmm-9061003c-contract.md`) and is decoded by `dmm.ko` on the AP,
not by `cpapp-b.bin`; it is out of scope here.

## 9. Runtime confirmation (`E9218`, `cp-run-042/043`)

Two observer-free runs supplied the captured file at the address the resolver returns and
measured the parser's own bookkeeping on the guest
([E9218](9218-a6700-cp-unit-config-stream-and-init1-progress.md)). These values
were **not** re-measured by the static work in this document and no emulator was started
for it; they are quoted because they check exactly the offsets and pointers below.

- **[O]** `[0x019D8074] = 0x09A08E00` (the address `FUN_005F278C` returned, where the blob
  was preloaded) and `[0x019D8078] = 0x0000ABC4` (the cursor after the last `0x2C` trailer
  read, exactly the file size). All three readers (§1) consumed the whole file, which also
  settles the third-section question: `0x9600..0xABC4` is the `FUN_00C02BEE` group/member
  section plus the trailer, not unread padding.
- **[O]** `[0x023A3C60] = 0x0257B7A4` and `[0x023A3D00] = {0x0257BCA4, 0x1F, 1}`: stage-A
  block 0 points at `TABLE_A_ENTRIES` and stage-B block 0 at `TABLE_B_ENTRIES`, with the
  header of the file's block 0 — the `+0x00`/`+0x08`/`+0x0C` write path of §4.
- **[O]** `[0x019D8070] = 0x025B6A68`, and `0x025B6A68` holds
  `{0x00173762, 0x025B8A68, 0x00170D0B, 0x025B8A70}`: `FUN_00C02BEE` installed the
  registry and wrote two `{group id, member-array pointer}` records whose ids are the first
  two group records of the file (`0x173762`, `0x170D0B`, §8) and whose member pointers are
  `0x025B8A68` and `+8` — exactly the `4`-byte member plus `4`-byte terminator each group
  consumes.
- **[O]** With the blob supplied, no `UNMAPPED` was logged and core 0 moved through
  `0x005E94F8`/`0x00602360`/`0x00602F68` instead of parking in the exception monitor at
  `0x001521FC` (the `E9217` boundary).
- **[O]** Controls: stock `Backup.bin` plus the same preload leaves `[0x019D8070] = 0`
  (`cp-run-041`), and the patched map without the `DmmCfg` bytes reads only zeros — cursor
  `0x550` — and also leaves the registry `0` (`cp-run-044`).
- **[A]** The input was constructed, not stock: the `Backup.bin` map-A payload at file
  `0x70364` was changed from `{0x110C4000, 4}` to `{0x09A08E00, 8}` (the value map B
  already carries) and `DmmCfg.bin` was preloaded at `0x09A08E00`. The shipped window table
  has no segment-4 entry, so the patched payload reaches that address through the existing
  segment-8 window (`0x8_00000000..0x8_80000000`, base 0).
- **[U]** The loader's own choice of B-type record and segment-4 window. The run proves the
  **blob contract**, not the stock loader path; modelling the EXBL/NOR stage remains the
  next receipt for a stock boot.

Together with §8 this closes the read side (resolved address, cursor, both parser stages)
and the write side (stage-B block 0 and the registry pointer) on a running guest, while the
input itself stays explicitly marked constructed.

## 10. Fixtures and tool

`tools/research/cp_unit_config.py` (module `tools.research.cp_unit_config`) is the builder,
the parser model and the validator:

```sh
python3 -m tools.research.cp_unit_config build  <out.bin> [--stage-a] [--default] [--groups]
python3 -m tools.research.cp_unit_config dump   <file> [--json]
python3 -m tools.research.cp_unit_config check  <file>
python3 -m unittest tests.test_cp_unit_config -q
```

- `build_stage_a()` = block record + the eleven observed extent records + the `-1` entry
  terminator + the stage-A sentinel block + a stage-B sentinel block (`0x1E0` bytes, a
  complete stream with an empty second table). `build_stage_a()[:0x190]` is
  **byte-identical** to `DmmCfg.bin[0x0000:0x0190]`, asserted in
  `tests/test_cp_unit_config.py::DmmCfgTests::test_observed_stage_a_fixture_is_byte_identical`.
- `build_default()` = that stage-A part, one modelled stage-B block carrying the observed
  block-0 header (`+0x08 = 0x1F`, `+0x0C = 1`, `0x01` payload) and two observed entries,
  its sentinel block, two observed group records and the observed `0x2C` trailer: `0x2C0`
  bytes. The stage-A prefix is captured bytes; the stage-B tail and group section are
  constructed (`[A]`) to exercise the second reader, whose real file has 176 blocks.
- `build_minimal()` = two sentinel blocks, `0xA0` bytes. The parser accepts it and returns
  0, but block 0 keeps `+0x00 = 0` and `FUN_00BFFA2E` dereferences that field, so it is a
  parser-legal *boundary* fixture, not a usable table ([O] code path, [I] consequence).
- `parse()` replays `FUN_00C00FA8` instruction for instruction, including the counters and
  the fatal/carry-on distinction (`ParseError.fatal`); `parse_groups()` does the same for
  `FUN_00C02BEE` plus the trailer. `validate()` is the builder-side pre-check; `rebuild()`
  re-emits a parsed stream, which is what makes a real capture a test vector.
- Generated receipts (`artifacts/a6700-boot/analysis/cp-unit-config/`, git-ignored):
  `fixture_min.bin` (`90b36671…e1ab`, `0xA0`), `fixture_stage_a.bin`
  (`6d854a8f…a007`, `0x1E0`), `fixture_default.bin` (`69d21c8c…23f8`, `0x2C0`),
  `dmmcfg_dump.txt`, `dmmcfg_parse.json`, `receipt.json` (with the runtime cross-check),
  the Ghidra decompiles/decodes (`decomp_*.json`, `disasm_*.json`, `ghidra_*.json`) and
  `capstone_key_ranges.txt`.

## 11. Unknowns and next receipts

1. **[U]** The stock loader's resource entry for `0x00FA0182`: which media/offset it
   assigns and which record type/window it picks. `cp-run-042/043` (§9) supplied the file
   with a patched `Backup.bin` payload and a preload, so the *contract* is closed on the
   guest but the loader path is not; modelling the EXBL/NOR stage is still the next
   receipt (`E9217`).
2. **[U]** `+0x04`/`+0x06` of a block record and `+0x04` of an entry record: copied, never
   read by any analysed function. The `attr_hi == 5` special case is the only consumer of
   an attr half.
3. **[U]** The 64-byte block payload: sparse byte array in `DmmCfg.bin`; only
   `FUN_00C009E4` reads one byte (`+0x10 + n`) and only `FUN_00C00F5A` reads `+0x38` of
   the *default* template.
4. **[I]** What `FUN_00C00CA8`'s continuation chain (`block+0x08`) builds; the chain is
   visible in the disassembly, but no dynamic receipt shows the resulting registry.
5. **[A]** The `0x2C` trailer is a build stamp; nothing reads its bytes.
6. **Now closed for a supplied blob** (`cp-run-042/043`, §9): `INIT1` moved past the
   `0x00C0135E` boundary with `[0x019D8070] != 0` and `[0x023A3D00]` non-zero. Open: the
   same result from the stock loader, and `FUN_00C00CA8`'s registry contents (item 4).

## 12. Commands used

```sh
curl -s 'http://127.0.0.1:8089/disassemble_function?program=/cp/cpapp-b.bin&address=0xC00FA8'
curl -s 'http://127.0.0.1:8089/force_decompile?program=/cp/cpapp-b.bin&address=0xC00FA8'
curl -s 'http://127.0.0.1:8089/force_decompile?program=/cp/cpapp-b.bin&address=0xBFFA2E'
curl -s 'http://127.0.0.1:8089/get_xrefs_to?program=/cp/cpapp-b.bin&address=0x023A3C60'
~/qemu-a6700-build/venv/bin/python - <<'PY'   # capstone 5.0.7, CS_MODE_THUMB
from capstone import *
d=open('artifacts/a6700-boot/cp-fw/cpapp-b.bin','rb').read()
for i in Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(d[0xC00FA8-0x108000:0xC012D2-0x108000], 0xC00FA8):
    print(f"{i.address:08x} {i.bytes.hex()} {i.mnemonic}\t{i.op_str}")
PY
python3 -m tools.research.cp_unit_config check artifacts/a6700-boot/cp-fw/DmmCfg.bin
python3 -m unittest tests.test_cp_unit_config -q
```

Ghidra was used read-only (no rename, no re-analysis, no `disassemble_bytes` on the Thumb
range); the capstone decode of `0xC00FA8..0xC012D2` in
`artifacts/a6700-boot/analysis/cp-unit-config/capstone_key_ranges.txt` is the independent
transcription, and every offset quoted above appears in both.
