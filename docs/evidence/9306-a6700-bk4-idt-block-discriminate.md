# E9306 - A6700 BK4 item `0x00FA007B`: none of the five `0x003D` producer stores is the IDT block (negative, ranked)

Date: 2026-11-30. Static analysis only: read-only Ghidra queries on the shared `/cp/cpapp-b.bin`
(`127.0.0.1:8089`), the measured inputs of E9301 section 12, and one git-ignored check script
extended (`artifacts/a6700-boot/analysis/caminit-overlay/item7b_consumer_check.py`, 112 `[PASS]`,
exit 0). No QEMU run, no camera, USB, SD, `/dev/mem`, or service mode. No Ghidra write: no
`create_function`, rename, retype, re-analysis, or save (change token unchanged, section 7). No map
registration, no shared doc, no commit.

Labels: **[O]** observed (a Ghidra read/decompile/listing, a pinned file byte, a measured trace
line); **[I]** inference from [O]; **[A]** assumption or chosen value; **[U]** unknown.

Builds on [E9301](9301-a6700-bk4-item-7b-consumer.md) (the `0x7B` consumer contract and its section
12 store trace), [E9300](9300-a6700-caminit-overlay.md), [E9297](9297-a6700-caminit-fault.md) and
[E9220](9220-a6700-cp-next-device-boundary.md) (the CP config/registry map).

## Summary

- The five non-stack in-window stores of E9301 section 12 fall into **two groups**, and neither is an
  IDT SA-version block.
- **Four of the five (`0x00C0012E`, `0x00C00130`, `0x00C0016C`, `0x00C00DB4`) are the CP
  config/Backup registry**: the registry scan/allocate routine `FUN_00bffd62` (callers
  `FUN_00bffce4` -> `FUN_00c01c68` / `FUN_00c0283c`, the E9220 "registry scan") and its id allocator
  `FUN_00c00d34`. They write **the number 61 (`0x3D`)** into a sequence counter, a new node's serial
  field `+0x3C`, the parent descriptor's child count `+0x34`, and the allocator cursor. All four are
  scalars/fields, not block headers [O for the code and the addresses; I for the field roles].
- **The fifth (`0x006122A4`) is not a producer at all.** It is the first store of a 12-byte `memcpy`
  inside `FUN_00bcd938`, which registers one Backup key into a 0x14-byte registry node: `memcpy(node+8, desc, 0xC)`.
  The copied word `0x000D003D` is the **Backup key `{module 0x000D, item 0x003D}`** - entry 40 of the
  74-entry key table at `0x010D6504` that `0xA5A07A` hands to `Backup_write_multi` [O for the table,
  the call and the copy; I for the identification of the copy with the trace line].
- **Verdict: negative, no tie.** No one of the five writes a block whose **first** halfword is
  `0x003D`. Ranking by "could this be a block header" is `0x006122A4` > `0x00C00130` >
  `0x00C0016C` > `0x00C0012E` > `0x00C00DB4`; the first is an interior word of a node, the rest are
  counters. No overlay value is derived (E9301 section 6 stands unchanged).
- One bounded, read-only measurement was proposed in section 11 and has since been **run once**
  (section 12: a memory dump at the CAM_INIT stop, fault seen at 7.9 s). It confirms the negative:
  no `0x003D`-headed block exists in the two candidate windows, and the four counters have moved to
  `0x71`..`0x87`.

## 0. Tool attribution and the one capability gap

| Question | Answered by | Notes |
| --- | --- | --- |
| `FUN_00612240` (hit 1), `FUN_00bffd62`, `FUN_00c00d34`, `FUN_00bcd938`, `FUN_005503f8`, `FUN_00c00706` | Ghidra `disassemble_function`, `get_functions` [O] | ARM memcpy and the Thumb registry functions are defined in the restored program |
| Instruction merely searched for (`movt`, `get_xrefs_to`) | Ghidra `search_instructions`, `get_xrefs_to`, `read_memory` [O] | table/global xrefs |
| `0x00A59EEE`, `0x00A59F8A`, `0x00A5A07A`, `0x00A5A102` (the key-table cluster) | **capstone 5.0.7** on the pinned file [fallback, stated] | `get_functions` at `0x00A59FBE` returns "Function not found": the cluster is undefined Thumb; the program is `ARM:LE:32:v7`, whose listing decodes these bytes as ARM |

Every byte the capstone listing rests on is pinned in the check script against the file, and the
file bytes equal the Ghidra `read_memory` bytes at the overlapping addresses [O]. No function was
created in the shared program (section 7).

## 1. Inputs and identities

| Input | SHA-256 | Role |
| --- | --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` | CP image, flat base `0x00108000`; Ghidra `/cp/cpapp-b.bin` |
| `artifacts/a6700-boot/analysis/run-7b-store-trace-01/store-trace.log` | `125234b2da3363886c171bfd23d3d9e39555b039acbea4217b88c20a6913ba7b` | the E9301 section-12 receipt; not re-run here |
| plugin `cp_store_trace.so` | `c4e744ee2f06077e7f7281aeee54ae0a9d8386b5764a5c107d706b5b119b5b06` | observer that produced the five hits |

Address convention: Ghidra address = file offset + `0x108000` [O, re-checked in this round].

## 2. Per-candidate decode (deliverable)

| # | PC | containing function | instruction and what it writes | address and structure offset | block start? | IDT link |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `0x006122A4` | `FUN_00612240`, 576 B, ARM, 1943 callers = **`memcpy`** | `stmge r0!,{r3,r12,lr}`: first store of a 12-byte copy; copies `desc[0] = 0x000D003D` | `0x036109D8` = node `0x036109D0` **+ 8** (a 0x14-byte registered node; `node[0]` at `0x036109D0` is the node's own address) | **No** (interior, +8, of a registry node) | none: the word is a Backup **key**, module `0x000D` item `0x003D` |
| 2 | `0x00C0012E` | `FUN_00bffd62`, 1796 B, Thumb | `str r1,[r3]`: writes the incremented **sequence counter** | `0x022D66E8` = `*(0x019D7BD0)` **+ 0**: a `u32` counter | offset 0 of a scalar, not a block | none |
| 3 | `0x00C00130` | `FUN_00bffd62` | `str r1,[r5,#0x3C]`: the same `r1` into the **new node's serial field** | `0x022B4D1C` = node `0x022B4CE0` **+ 0x3C** (node has a `+0x44` next link) | **No** (+0x3C of a 0x44-byte node) | none |
| 4 | `0x00C00DB4` | `FUN_00c00d34`, 144 B, Thumb (the id allocator) | `str.w r2,[lr]`: the incremented **allocator cursor** | `0x022CF2C0` = `*(0x019D7BB0)` **+ 0**: a `u32` cursor | offset 0 of a scalar, not a block | none |
| 5 | `0x00C0016C` | `FUN_00bffd62` | `str.w r1,[r10,#0x34]`: the parent descriptor's **child count**, `[r10,#0x34]+1` | `0x022B3AF4` = `0x022B3AC0` **+ 0x34**; `0x022B3AC0` is the registry root `[0x019D7BAC]` of E9220 | **No** (+0x34) | none |

None of the five PCs lies in the IDT/`idt_top` code span `0x0027xxxx..0x002F9xxx` [O]. The strings
that name that module are `idt_top_check_sa_version` (`0x002F95C4`), `[IDT]: ...`
(`0x002EA328..`), and `IDT_TOP` / `SyncResMgr::GetVSyncCSData: IDT_TOP_ERR` (`0x00F9A49C`,
`0x00F9A831`) [O, `search_strings`].

## 3. The four `0xC00xxx` stores: one registry subsystem, the number 61

### 3.1 `FUN_00bffd62` - the config/Backup registry scan and node allocator [O]

Ghidra decompile and listing. The routine takes `(id u32, mask u32, param u32, out **node)`, rejects
`id >> 8 > 8` (`cmp r0,#8; bhi`), takes the list head at `*(0x019D7BCC) + id*8` (8-byte records), walks
the singly linked list (`[node+0x44]` next), and creates a node when `[node+0x24]` equals `id` and the
node is free. Node fields used by the code:

| Offset | Field | Evidence |
| --- | --- | --- |
| `+0x02` | flags (bit 0 = "allocated") | `ldrh`, `orr #1`, `strh` at `0x00C0006C`/`0x00C00132` |
| `+0x04` | mask tested against `param_2` | `ldr r0,[r5,#4]; tst r0,r12` |
| `+0x08`/`+0x0C` | 64-bit range (base, length) | `ldmia r2,{r0,r1,r2}; adds r11,r2,r0` |
| `+0x14` | limit compared with `FUN_00c00ee0` output | `ldr r0,[r10,#0x14]` |
| `+0x20` | parent descriptor | `str r10,[r5,#0x20]` |
| `+0x24` | owning id/key (`param_1`) | `str r0,[r5,#0x24]` from `[r9]` |
| `+0x2C`/`+0x30` | `-1` / `0` markers | `str r0,[r5,#0x2c]`, `str r2,[r5,#0x30]` |
| `+0x34` | child count (hit 5) | `ldr.w r1,[r10,#0x34]; adds r1,#1; str.w r1,[r10,#0x34]` |
| `+0x38` | copy of the parent's `+0x3C` | `ldr.w r0,[r10,#0x3c]; str r0,[r5,#0x38]` |
| `+0x3C` | **serial** (hit 3) | `ldr r0,[r3]; add +1; str r1,[r3]; str r1,[r5,#0x3c]` |
| `+0x44` | next in bucket | `ldr r5,[r5,#0x44]` |

`FUN_00c00706` (called through `FUN_00c00dc4`) is the bucket insert: it links the node at
`[bucket + key<<3]` and writes `+0x40`/`+0x44` [O].

Callers: `FUN_00bffce4` (the wrapper that reads `0x019D7BD4`/`0x019D7BD8` and rejects when
`table[idx] > 0x3F`), itself called from `FUN_00c01c68` and `FUN_00c0283c` [O]. E9220 identifies
`0x00C0283C` as the config stage's "registry scan for code 2" [O, E9220 section 6.1].

### 3.2 The three in-window stores of that function [O]

At `0x00C000A8..0x00C000B2` the code loads `0x019D7BD0` and stores its **value** in the frame; the
node path then uses it as a pointer to a `u32` counter:

```text
00c00122  ldr  r3,[sp,#0x8]      ; r3 = *(0x019D7BD0)
00c00124  ldr  r0,[r3]           ; r0 = counter
00c00126  cmn  r0,#2             ; if counter != -2 ...
00c0012c  add  r1,r0,#1          ;   r1 = counter+1
00c0012e  str  r1,[r3]           ; hit 2: counter := r1        -> 0x022D66E8
00c00130  str  r1,[r5,#0x3c]     ; hit 3: node serial := r1    -> 0x022B4D1C = node+0x3C
```

and, after the second (tail-segment) path,

```text
00c00160  ldr.w r1,[r10,#0x34]   ; parent child count
00c00164  ldr.w r0,[r8,#0xc]
00c00168  adds  r1,#1
00c0016a  add   r11,r0
00c0016c  str.w r1,[r10,#0x34]   ; hit 5: parent count := r1   -> 0x022B3AF4 = 0x022B3AC0+0x34
```

`0x022B3AF4 - 0x34 = 0x022B3AC0`, and E9220 records `[0x019D7BAC] = 0x022B3AC0` (the registry root
object) [O, E9220 section 6.1]. So hit 5 increments a counter in the registry root, and hits 2/3
write the same value into a counter and into a new node's serial [O for the stores; I for "child
count" / "serial"].

### 3.3 `FUN_00c00d34` - the id allocator, and the cursor store [O]

```text
00c00d38  movw r0,#0x7BB8 ; movt r0,#0x19D ; ldr r12,[r0]   ; r12 = *(0x019D7BB8) = free count
00c00d44  ldr  r0,[r12]                                     ; if 0 -> return 0
00c00d58  r3 = *(0x019D7BBC)                                ; used-flag array
00c00d62  lr = *(0x019D7BB0)                                ; id cursor
00c00d66  r1 = [lr]                                         ; current candidate
00c00d6a  r0 = [r3, r1<<2]                                  ; slot state
00c00d8e  [r3, r1<<2] = 0                                   ; mark used
00c00da2  [*(0x019D7BC0), r1<<2] = -1                        ; per-id value
00c00dae  cmp r1,#0x57F ; if <.  r2 = r1+1
00c00db4  str.w r2,[lr]                                     ; hit 4: cursor := r2 -> 0x022CF2C0
```

So the allocator scans `0x580` (1408) ids from a cursor, marks the slot, and advances the cursor.
The store at `0x00C00DB4` is that cursor update [O]. Its callers are `FUN_00bffa2e` (the config
parse, E9220 "the parse at `0x00BFFA2E`") and `FUN_00bffd62` [O].

### 3.4 Why all four carry `0x3D`, and one order caveat [O, I, U]

- Hits 2 and 3 are the two stores of the **same value in the same instruction pair** (`str r1,[r3]`
  then `str r1,[r5,#0x3c]`), so they are one event [O].
- The value `0x3D` means the counter/serial/cursor/child-count all reached **61** at that moment.
  Four independent counters of one subsystem reaching the same value in the same event is
  consistent with one registry allocation [I].
- Caveat [U]: the trace order is hit 2, hit 3, **hit 4**, hit 5, but the decoded `0x00C00130 ->
  0x00C0016C` span contains only one call (`0x00C00144 bl 0x00C00DC4`, a bucket insert that never
  reaches `0x00C00D34`). A task switch or an interrupt on vCPU 2 between the stores is the most
  plausible explanation; the exact interleaving is not established. It does not change the
  discrimination: hit 4 is a cursor update in code that cannot be a block header.

Negative observation carried from E9301 section 12.7: **no width-2 store of `0x003D` exists in the
window** [O]. A version header written as a halfword would have appeared; none did.

## 4. The `0x006122A4` store: a Backup key inside a registry node

### 4.1 The containing function is `memcpy`, and this is its first store for a 12-byte copy [O]

`FUN_00612240` (ARM, 576 B, 1943 callers) is the libc `memcpy`: `stmdb sp!,{r0,lr}`, alignment split
on `(dst&3)`/`(src&3)`, `ldmia`/`stmia` at 0x20/0x10/0x0C/0x08/0x04/0x01 granularity. The tail for
12-byte chunks is:

```text
0061229c  adds  r2,r2,#0x14
006122a0  ldmge r1!,{r3,r12,lr}
006122a4  stmge r0!,{r3,r12,lr}   ; hit 1 PC; r3 -> [r0], r12 -> [r0+4], lr -> [r0+8]
006122a8  subsge r2,r2,#0x0C
006122ac  bge   0x006122a0
```

For `len = 0xC` the function reaches this block with `r2 = 0` and executes **exactly one** iteration,
so `0x006122A4` is the **first** store of the copy, and the word logged at `0x036109D8` is the
**first** source word [O, from the listing's control flow]. The logged PC itself confirms that both
pointers were 4-aligned (otherwise the byte or unaligned paths at `0x006122F8`/`0x00612328` run and
`0x006122A4` is not executed) [O]. Because ARM multi-register stores are emitted per register, the
logged address identifies the register: address = base => the word is `desc[0]` [O].

### 4.2 The caller: `FUN_00bcd938` registers one descriptor as a node [O]

```text
00bcd95c  cbz  r0,0x00bcd99a
00bcd95e  movs r0,#0x14              ; node size
00bcd960  blx  0x0060c720            ; malloc(0x14)
00bcd968  mov  r4,r5
00bcd96a  add.w r0,r5,#8             ; dst = node + 8
00bcd96e  mov  r1,r6                 ; src = descriptor
00bcd970  movs r2,#0xC               ; len  = 0xC
00bcd972  str.w r5,[r4],#0x4         ; node[0] = node (r4 = node+4)
00bcd976  blx  0x00612240            ; memcpy(node+8, descriptor, 12)
00bcd97a  ... 0x005586a4(0x003E414E, node+4, 0x00BCD9AD, node)
```

So `node` is a 0x14-byte object whose first word is its own address and whose `+8..+0x13` are
`{key, tag, handler}` copied from a 12-byte descriptor [O]. The destination of hit 1 is therefore
**`node + 8`**, and `0x036109D8 - 8 = 0x036109D0` is the node [O].

### 4.3 The descriptor and the key table: `0x000D003D` = module `0x000D`, item `0x003D` [O]

The descriptor is built in the undefined Thumb function at `0x00A59F8A` (capstone, stated in
section 0), which loops over 74 entries:

```text
00a59f8a  push {r4-r7,lr} ; push.w {r8,sb,sl} ; sub sp,#0x10
00a59f94  movw r8,#0x6504 ; movt r8,#0x10D     ; key table
00a59f98  movw sb,#0xa133 ; movt sb,#0xA5      ; tag 0xA5A13300
00a59f9c  movw sl,#0x63c8 ; movt sl,#0x10D     ; value table
00a59fa0  movw r6,#0x4a48 ; movt r6,#0x194     ; out array
00a59fb8  ldr.w r0,[r8,r5]                     ; key = keytab[i]
00a59fbe  strd  r0,sb,[sp,#4]                  ; desc = {key, 0xA5A13300}   <-- trace hit
00a59fc2  ldr.w r0,[sl,r5] ; str r0,[sp,#0xc]  ; desc[2] = valtab[i]
00a59fc8  adds  r0,r6,r5 ; bl 0x00bcd938       ; register(out[i], desc)
00a59fce  adds  r5,#4 ; cmp r5,#0x128 ; bne     ; 0x128/4 = 74 entries
00a59fd6  bl 0x0054ff0c(0x010D6504, 0x010D63C8)
```

The key table at `0x010D6504` holds **74 `u32` words `{u16 item, u16 0x000D}`**, `0x6B, 0x46, 0x4E,
0x0F, ...`, ending at `0x010D662C` [O]. Entry 40 is `0x010D6504 + 0xA0 = 0x010D65A4` and its word is
`0x000D003D` [O], the only `0x000D003D` word in the image (the other 4-byte occurrence is a `u16`
data run at `0x00C29E4E`) [O, byte scan].

The `0x000D` high half is the **module id**, not a version:

- `0x00A5A07A`: `movs r0,#0xD; movw r1,#0x6504; movt r1,#0x10D; movw r2,#0x63C8; movt r2,#0x10D;
  bl 0x005503F8` - `Backup_write_multi(0x0D, keytab, valtab)` [O for the call and the arguments; I
  for the routine name, which is the log label at `0x005504B0`, `Backup_write_multi`, used by the
  routine's own error path].
- `0x00550426`: `cmp.w r4,r0,lsr #16` - the routine rejects a key whose **high half is not the
  module id** [O]. All 74 keys pass.
- `0x00A5A102`: a lookup that compares a `u32` argument (`r1`) against the same table and forwards
  `0x00BCCF2E(r0=0x0D, r1=key, r2=valtab[i])` [O], the same Backup-read family as `0x00BCCEDA` (the
  `0x7B` resource read) [O, E9297/E9301].

So hit 1's word is the Backup key **module `0x000D`, item `0x003D`** [I, from the table, the module
check and the call], and it is written at **`node + 8`** of an allocation node, not at a block start
[O].

### 4.4 The trace's own bridge [O]

The in-window stack hit at `0x00A59FBE` (`addr=0x02C49ED4`, width 8, `value=0xA5A13300000D003D`)
is exactly `strd r0,sb,[sp,#4]` in the loop above: the descriptor `{0x000D003D, 0xA5A13300}` at
`0x02C49ED4`. The next in-window hit is `0x006122A4` copying `0x000D003D` to `0x036109D8`. The
descriptor address that `FUN_00bcd938` reads (`r6 = r1`) is the same `0x02C49ED4` [O]. That is why
the copy is identified with this call and not with the other 1942 `memcpy` callers [I, high
confidence]. Residual [U]: a different `memcpy(dst, src, 0xC)` with the same source word cannot be
excluded from the trace alone, but it would have to share both the source address and the length.

## 5. Ranking and verdict

Ranked by "could this be the IDT top SA-version block", best first:

| Rank | PC | why it ranks here | disqualifier |
| --- | --- | --- | --- |
| 1 | `0x006122A4` | the only candidate that writes a **data word** (`0x000D003D`) with a header-like two-halfword shape, and the only one copied from a static table | it is the **key of a Backup item** (module `0x000D`, item `0x003D`) at **node+8** of a 0x14-byte registration node; the node's first word is its own address, not `0x3D` |
| 2 | `0x00C00130` | lands in a freshly allocated node (`0x022B4CE0`) | `+0x3C` of a 0x44-byte node; the value is a **serial = 61** |
| 3 | `0x00C0016C` | lands in the registry root object `0x022B3AC0` (E9220) | `+0x34`; the value is a **child count = 61** |
| 4 | `0x00C0012E` | offset 0 of its object | the object is a bare `u32` **counter** (`*(0x019D7BD0)`); transient |
| 5 | `0x00C00DB4` | offset 0 of its object | the object is the id allocator's **cursor**; transient |

**Verdict [O, derived]: negative, and not a tie.** None of the five is the block the `0x7B` consumer
needs. The consumer requires a readable `P` that passes `FUN_005F278C` and whose **first** halfword is
`0x003D` (E9301 section 2). Four candidates write counters into scalar/field slots of the CP
config/Backup registry; the fifth writes a Backup key at `node+8`. A `P` pointed at any of them would
be a fabricated address that happens to read `0x3D` for a moment, not an IDT block.

## 6. What an overlay or input fix would have to supply

- **[O] contract (unchanged from E9301 section 2):** the value `V` of BK4 item `0x00FA007B` must
  translate (window row 1, or another row) to an address `P` that is readable, passes
  `FUN_005F278C` (walk returns 0 and output bit 2 clear), and holds `u16 0x003D` at `P`.
- **[I] placement:** the block must be at a **block start**, because the resolver tests the first
  halfword. None of the five stores writes at a block start of an IDT-shaped block.
- **[I] value:** a block matching the name `idt_top_check_sa_version` would carry the SA version
  (`0x3D`) as its first field, plausibly beside a module/type halfword as in the `0x000D003D` shape -
  but that shape is a **Backup key** in the one place it is produced, so the resemblance is not
  evidence.
- **[A] no value chosen.** Choosing any of the five (for example `V = 0x8_022B3AF4`, the E9301
  section 12.6 placeholder) is a test hack that would make the compare pass while `P` is a node
  field. It is not a derivation and is not proposed here (AGENTS section 4).
- **[U] unchanged:** the retail value of item `0x7B`, and the location/content of the real IDT SA
  block, are still not measured (E9301 sections 6 and 8).

## 7. Checks and tool state

`item7b_consumer_check.py` gained 34 pins in this round: 22 instruction-byte pins for the five PCs
and their call chains, the 74-entry key-table shape (entry 0, entry 40, the `0x000D` high half,
the `0x010D662C` end, the value table, the `Backup_write_multi` string), and four arithmetic pins
(`0x022B4CE0+0x3C`, `0x022B3AC0+0x34`, `0x036109D0+8`, `0x3D = 61`).

```sh
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/caminit-overlay/item7b_consumer_check.py
```

Output: 102 `[PASS]` lines (68 before this round, 34 new) and `static checks: ALL PASS`, exit 0 (run
at record time). Git-ignored under `artifacts/`; not committed. Round 2 added 10 dump-receipt pins
(section 12.3), so the script now reports 112 `[PASS]` with the run dir present.

Ghidra state: `/cp/cpapp-b.bin`, base `0x00108000`, `ARM:LE:32:v7` (variant ambiguous), 48721
functions. Change token `1796054278861:ebd8071b:9158389`, `unsaved_changes: false`, saved_time
`1796054278861`, **identical before and after this round** [O, `get_change_token`, `get_metadata`].
No function was created, renamed, retyped, re-analyzed or saved. The copy `/e9301-cortex/cpapp-b.bin`
was not opened. No program other than `/cp/cpapp-b.bin` was read.

## 8. Open questions

- **Q1 [U]:** who writes the real IDT SA-version block. The read-only string `dgi_idt_sa_init`
  (`0x00277A1C`) and `dgi_idt_sa_conv_phys64_to_mmu` (`0x00277944`, referenced by
  `FUN_002778DC` at `0x27791A`) name the driver family, but neither function was decoded here.
- **Q2 [U]:** the exact interleaving of hit 4 between hit 3 and hit 5 (section 3.4).
- **Q3 [U]:** whether the IDT block is a static image region, a `loader_spi.bin` region, or a runtime
  buffer; E9301 section 5 lists 565 passing addresses and none is identified.
- **Q4 [U]:** retail BK4 map-A value of item `0x7B` (E9301 Q1) - unchanged and still decisive.

## 9. Corrections to earlier records [O]

- **E9301 section 12.6, "plausibly a boot-time routine that writes header words of runtime tables":**
  refined. The `0x00C00xxx` cluster is the CP **config/Backup registry** (`FUN_00bffd62`,
  `FUN_00c00d34`, called from the config stage of E9220), and the words it writes are **counters**
  (sequence, serial, child count, cursor), not header words of tables. The `0x006122A4` store is a
  `memcpy` inside the registration `FUN_00bcd938`, not a register write of a table header.
- **E9301 section 12.6, overlay candidate `V = 0x8_022B3AF4`:** that address is the registry root's
  child-count field (`0x022B3AC0 + 0x34`). It was already labelled `[A]`; this record shows it cannot
  be a derivation, and it is withdrawn as a candidate.
- **E9301 section 12.9, "name the producer PCs":** done for all five (section 2). The producer of the
  IDT block remains unidentified (section 8, Q1).

## 10. Commands

Static pins (read-only, git-ignored, stdlib only):

```sh
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/caminit-overlay/item7b_consumer_check.py
```

Ghidra queries, all read-only, `program=/cp/cpapp-b.bin`: `disassemble_function` (`0x00612240`,
`0x00bffd62`, `0x00c00d34`, `0x00bcd938`, `0x005503f8`, `0x00c00706`, `0x00bffce4`, `0x00c00dc4`,
`0x00c00e02`, `0x00c00ee0`, `0x00c00f2e`), `get_functions` (containment of the five PCs; callers and
callees), `get_xrefs_to` (`0x010D6570`, `0x010D65A4`, `0x036109D8`, `0x00277A1C`, `0x00277944`,
`0x002F95C4`), `read_memory` (`0x010D64E0` 384 B, `0x010D63C8` 288 B, `0x00108370`, the instruction
bytes of section 2), `search_instructions` (`movt`), `search_strings` (`IDT`, `sa_version`,
`idt_top`), `search_tools` / `load_tool_group` (analysis, xref). Not run: no `create_function`, no
`save_program`, no `reanalyze`, no QEMU, no `knowledge_map build`.

Capstone listing of the undefined cluster `0x00A59EEE`, `0x00A59F8A`, `0x00A5A07A`, `0x00A5A102`
(capstone 5.0.7, Thumb, on the pinned file), plus two byte scans of the same file for `u32
0x000D003D` and for `movt #0x0361`/`movw #0x6504` pairs.

## 11. Next boundary (executed in section 12 for the dump half)

Static: decode `dgi_idt_sa_init` (and the IDT SA driver around `0x00277xxx`) for the store that
writes the SA version block, and check whether that block's address is expressible through the
`0xCD0960` window rows. That is a read-only Ghidra step and does not need a run.

One bounded measurement (a separate go-ahead; **not run**): one read-only `--dump-mem` at the
`CAM_INIT` stop of the E9300 overlay configuration, covering `0x022A0000:0x40000` and
`0x03610000:0x2000`. It reads the object at each of the five addresses at the moment of the check and
settles persistence and the neighbouring words (for example whether the node at `0x036109D0` is the
`memcpy` target). It cannot promote a counter to a block: the decode already excludes that. The
decisive input remains the retail `0x7B` value (E9301 section 6.1).

## 12. Addendum 2026-11-30 (round 2): memory dump at the CAM_INIT stop

The section-11 measurement was run **once**, read-only. Question: does any block whose first
halfword is `0x003D` exist at the CAM_INIT stop in the two candidate regions, and what does each
E9301 section 12.5 candidate hold then? Labels as above.

### 12.1 Mechanism and run discipline [O]

- The runner is unchanged. Its `--dump-klog --dump-after T` path is a **timed** dump (pmemsave at
  `T` seconds, then an HMP `quit`), so it cannot be aimed at the fault; a dump before the fault would
  have wasted the single run.
- New read-only tool `tools/research/cp_dump_on_fault.py` (commit `a4c10f02`, minimal and separate):
  it connects to the HMP unix socket the runner already exposes for the rundir, reuses
  `tools/research/a6700_fbdump.py`'s fail-closed `HmpClient` (`pmemsave` is the only command that
  client will ever send, so it cannot stop/resume/snapshot/quit the guest), polls the guest klog
  window `0xE0000:0x20000` every 0.5 s, and when the firmware's own report line `pc: 0x002f95a6`
  appears it waits 0.3 s for the report to finish and pmemsaves the klog and the two windows.
- **End condition = the fault, not a wall clock.** The orchestrating shell then sent `SIGTERM` to the
  exact QEMU PID (`pgrep -P "$RUNNER"`) and waited for the runner, which reaped it and wrote
  `summary.json`. `--timeout 300` was a backup only; the poller reported the fault at **7.9 s**, so
  the backup never bound. No gdbstub, no breakpoints, no guest writes, no HMP command other than
  `pmemsave`.
- Disclosed perturbation: each poll pauses the guest under the BQL for the length of the copy
  (`0x20000` B). The boot reproduced the E9300 run-03 fault exactly (section 12.3), so the polls did
  not change the path.

### 12.2 Command [O]

```sh
cd "$(git rev-parse --show-toplevel)"
A=artifacts/a6700-boot; R="$PWD/$A/analysis/run-7b-dumpmem-01"
QBIN="$PWD/$A/qemu-snapshots/qemu-system-aarch64-226a2520" \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run "$R" \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2 \
  --cp-aif-family 9 --cp-f348-window --cp-zpd-window --cp-camtdl-window --cp-tdlaif-ports 3 --cp-camtdl-ports 5 \
  --preload 0x9a08e00=$PWD/$A/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=$PWD/$A/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=$PWD/$A/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=$PWD/$A/cp-fw/loader_spi.bin \
  --preload 0xfe080000=$PWD/$A/cp-fw/MIS.bin \
  --cp-backup-overlay $PWD/$A/analysis/caminit-overlay/Backup-caminit-overlay-mapB.bin \
  --cp-backup-overlay-sha256 ccb63c7bca11770f044934ccb52692bdc3df49598b6d62ba2d052933e867144e \
  --cores 4 --timeout 300 --dump-klog --no-hmp-sample --dump-after 100000 --mmio-stop off &
RUNNER=$!
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.cp_dump_on_fault "$R" --watch 240
kill -TERM "$(pgrep -P "$RUNNER")"; wait "$RUNNER"
```

The flag set is the E9300 `run-caminit-03-ovl-mapb` set (E9301 section 12.3). `--dump-after 100000`
keeps the runner's own timed dump out of the way; `--no-hmp-sample` leaves the single HMP socket to
the poller.

### 12.3 Receipt [O]

Run dir `artifacts/a6700-boot/analysis/run-7b-dumpmem-01/` (fresh, git-ignored).

| Item | Value |
| --- | --- |
| runner status | `exit_status 0`, `verdict "exited"`, stop `write addr=0xf3410158 pc=0x0076ca86` (the E9300 first UNMAPPED line) |
| poller result | `fault_seen true`, signature `pc: 0x002f95a6`, `elapsed_s 7.9` |
| QEMU | `226a2520c8f78dfb1d9dc206b1678d217a29d25f9a6b2ea60ad6510e1983b9b1` |
| overlay (Backup) | `ccb63c7bca11770f044934ccb52692bdc3df49598b6d62ba2d052933e867144e` |
| `klog.bin` (0xE0000, 0x20000) | `d208275d2b599281d9501eb277f615e83221745989f1b867f99fb32a8c3dd985` |
| `cpreg_a.bin` (0x022A0000, 0x40000) | `bff68d8d24db49c6301ef6a9d63c6080dee301b3323605afbca8b1d9ee8a3edd` |
| `cpreg_b.bin` (0x03610000, 0x2000) | `d9f63bad36841550a83fa1fcabbb332396e700d832f9da9e06a01a82f567ee05` |
| `dump-on-fault.json` | `fba19aae00287803b10d5dbeb0fac377c631053fb0bd299d1c6baa699689275c` |
| `summary.json` | `b8f1107522ddc379c253470f5b6c89cadf86b61f2831c0962b2f1f8190c3a7d7` |
| `stderr.log` | `877d045e27ba6d8f839cc585b848ef08515c74bc3b8adbdbdbbf21fb15a0d937` |

Klog [O]: `Running Task: CAM_INIT (tid:0x0000009a)`, `cause: 4(data abort)`,
`translation fault, page (DFSR: 0x00000007, DFAR: 0x00000000)`, `pc: 0x002f95a6`, `lr: 0x002f9591`,
`sp: 0x02c49ee8`, `Stack: 0x00002000 @ 0x02c48000`, and the same `[stack dump]` words as E9300 run 03
(`0x02c49ef8: 0x00068d23 ...` where run 03 had `0x000736a9`; the difference is a timing-dependent
value in one frame word). The `0x7B` resolver is reached again; the abort is the same NULL read.

### 12.4 Per-region findings [O]

Even-offset `u16 0x003D` hits: **4 in `cpreg_a`, 1 in `cpreg_b`**; zero at odd offsets. Verbatim
32 bytes around each hit (16 before, 16 after):

| Region | VA | Context |
| --- | --- | --- |
| a | `0x022A1DC4` | `022A1DB4: b0 1d 2a 02 3c 00 00 00 bc 1d 2a 02 bc 1d 2a 02 3d 00 00 00 c8 1d 2a 02 c8 1d 2a 02 3e 00 00 00` |
| a | `0x022B3332` | `022B3322: 35 00 36 00 37 00 38 00 39 00 3a 00 3b 00 3c 00 3d 00 3e 00 3f 00 40 00 41 00 42 00 43 00 44 00` |
| a | `0x022B4D1C` | `022B4D0C: ff ff ff ff 00 00 00 00 00 00 00 00 16 00 00 00 3d 00 00 00 90 4c 2b 02 30 4d 2b 02 00 00 00 00` |
| a | `0x022B4D80` | `022B4D70: e0 4c 2b 02 80 4d 2b 02 00 00 00 00 00 00 00 00 3d 00 00 00 01 00 00 00 00 00 00 10 08 00 00 00` |
| b | `0x036109D8` | `036109C8: 98 48 94 01 1b 00 00 00 d0 09 61 03 00 fa d0 01 3d 00 0d 00 33 a1 a5 00 9d 2e a6 01 1b 00 00 00` |

What each hit is:

1. `0x022A1DC4` - the **first word of a 12-byte record**. The array base is `0x022A1AE8`, and its
   first `0x50` records are `{index, self+4, self+4}` with `index` equal to the record number for
   every one of them [O, checked]: `0x022A1AE8` = `{0x0, 0x022A1AEC, 0x022A1AEC}`, `0x022A1DB8` =
   `{0x3C, 0x022A1DBC, 0x022A1DBC}`, `0x022A1DC4` = `{0x3D, 0x022A1DC8, 0x022A1DC8}`. So the `0x003D`
   is the record's **index/id field**, not a version, and the record is an empty list head [I from
   the `next == prev == self+4` shape].
2. `0x022B3332` - one element of a run of ascending `u16` values `0x34, 0x35, 0x36, ...`, i.e. mid
   array of an id list, not a block start [O].
3. `0x022B4D1C` - **node `0x022B4CE0` + `0x3C`**, the serial written by E9301 hit 3. It persisted:
   the node's `+0x38` reads `0x16` and `+0x3C` reads `0x3D` (61) at the dump [O].
4. `0x022B4D80` - node `0x022B4D44` + `0x3C`, another node serial equal to `0x3D` [O].
5. `0x036109D8` - **node `0x036109D0` + 8**: `[0x036109D0] = 0x036109D0` (self), `[+4] = 0x01D0FA00`,
   `[+8] = 0x000D003D`, `[+0xC] = 0x00A5A133`, `[+0x10] = 0x01A62E9D` [O]. That is exactly the
   `{key, tag, handler}` layout decoded in section 4.2, with the handler equal to value-table entry
   40. The node allocated next, `0x036109E8`, carries key `0x000D003A` - key-table entry 41 - which
   confirms the table order [O].

No node or array start in either region reads `0x003D` except record 61 of the id-indexed array,
whose first field is its index by construction. There is **no block with a `0x003D` header** in
either region.

### 12.5 Persistence of the four counter candidates [O]

At the dump (7.9 s after the watch began; the dump follows the report by at most
`--poll + 0.3 s` = 0.8 s, because other vCPUs keep running while the CAM_INIT core is in the
exception monitor):

| Candidate | Address | Stored at E9301 | At this dump |
| --- | --- | --- | --- |
| hit 2 (sequence counter) | `0x022D66E8` | `0x3D` | `0x87` |
| hit 4 (allocator cursor) | `0x022CF2C0` | `0x3D` | `0x85` |
| hit 5 (parent child count) | `0x022B3AF4` | `0x3D` | `0x71` |
| hit 3 node start | `0x022B4CE0` | - | `0x3B` (the serial is at `+0x3C`) |

So any `P` pointed at the counters would fail `ldrh [P] == 0x3D` within a fraction of a second of the
check, and a `P` pointed at the node start would read `0x3B`. Only the node `+0x3C` serials and the
id-indexed array element still read `0x003D`, and all three are index/serial fields of identified
structures (sections 3 and 12.4).

### 12.6 Conclusion [O-negative] and the updated next boundary

- **[O-negative] for the fix class.** In the two measured windows at the CAM_INIT stop there is no
  `0x003D`-headed block: the five measured producers are four counters (now `0x71`..`0x87`) and one
  Backup key at a node's `+8`. The E9301 section 12.6 [I] ("the block is a runtime-written CP DRAM
  block produced inside the modelled run") is **not supported** by any measured store, and the
  section-12.6 overlay candidate `V = 0x8_022B3AF4` is dead twice over (a child-count field; `0x71`
  at the dump).
- **[I] The producer does not run in this configuration before the check**, at least not into these
  regions. The IDT SA-version block is either produced later (after the `0x7B` check, so the check
  cannot see it in this boot), produced by a path this overlay configuration does not reach, or
  published from outside the CP.
- **[U] Limits.** Only the two windows were dumped (`0x022A0000-0x022E0000`, `0x03610000-0x03612000`);
  CP DRAM outside them is unobserved, so "no `0x3D`-headed block anywhere in CP DRAM" is **not**
  claimed. One run, one configuration, not repeated. The poll pauses are disclosed (12.1).
- **[A] No value chosen.** Nothing in this measurement justifies an overlay value for `0x7B`.
- **Two remaining routes:**
  1. **Retail value of item `0x7B`** (E9301 section 6.1): needs the unit's own BK4 map-A dump, which
     is outside this authorization (the internal flash `B:/` is excluded).
  2. **Find the producer outside this boot phase.** The AP is a live lead: the AP writes CP DRAM
     through `pciedma` (E9239 C10 requires bank-B destinations inside CP DRAM `[0, 0x10000000)`;
     E9226 records the AP-side `a6700_pciedma_issue` path), so an IDT SA block could be published by
     the AP or by a later CP phase rather than by CP init. The static half of this route is the
     read-only decode of `dgi_idt_sa_init` (`0x00277A1C` is only a log label; `FUN_002778DC` is the
     neighbouring `dgi_idt_sa_conv_phys64_to_mmu`) and of the IDT SA driver around `0x00277xxx`.

Section 11's dump proposal is now executed; the next boundary is route 2 (static decode, no run) and,
if the owner authorizes a unit dump, route 1.
