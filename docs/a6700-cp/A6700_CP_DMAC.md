# A6700 CP-side DMAC and ring-publish contract (`0xF6780000`)

Date: 2026-11-30. Offline static analysis of `cpapp-b.bin` and of the two existing
contracts that describe the same link from the AP side. **No QEMU run, no camera, USB,
SD or `/dev/mem` access was made for this document.** Every runtime number quoted is a
preserved receipt of E9214-E9225 or a recorded guest measurement and is marked with its
record.

Labels: **[O]** read directly in instruction bytes, data words or a recorded guest
measurement; **[I]** inference from [O] facts; **[A]** assumption (a chosen model value,
not derived from firmware); **[U]** unknown.

Purpose: make the CP's DMA path an explicit, testable device contract, so a CP-side link
model can perform a bank-A publish, answer a bank-B pull and leave every guest-owned
decision to `cpapp-b.bin`. It extends, and does not replace:

| Document | Owns |
| --- | --- |
| [A6700_CP_AP_LINK.md](A6700_CP_AP_LINK.md) | the CP link code: registers, contexts, windows, qids, what the CP waits for |
| [A6700_LINK_PROTOCOL.md](A6700_LINK_PROTOCOL.md) | the host/CP frame codec (`WRITE`, `READ_REQ/RESP`, `BELL`) |
| [A6700_CP_LINK_AP.md](A6700_CP_LINK_AP.md) | the AP endpoint inside `sony-a6700.c` |
| E9215 §3.4 / §1.2 of `pciedma-direction-decode.md` | the **AP-side kernel** decode of the same DMAC (register map, bank routing, list shape) |
| this document | the **CP-side** DMAC register state machine, the command list, the publish ordering, and what a CP-side model must intercept |

Inputs:

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559`, `ARM:LE:32:v7`, image base `0x00108000` (E9218 §1) |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` | read only; the `cp-pcie-dmac` window at `:717`, the "NOT modelled" note at `:708-714`, the CPU/DRAM map at `:647-656` |
| AP kernel `usr_full/kmod/pcie-if.ko` + `pciedma` | SHA-256 `26f376a9025f0b56b5ede7ebabdbf5dd8a5235d6627abe2abfd1430e2af578bc` (E9214/E9215) |
| `docs/evidence/9215-…-upm-acks.md` §3.4 | the AP-side `pcidma_start`/`dma_start`/`pcieif_start_dma_multi` decode this document cross-checks against |
| `artifacts/a6700-boot/analysis/pciedma-direction-decode.md` | the AP-side static note (git-ignored); cited as "AP note §1.x" |
| `artifacts/a6700-boot/analysis/cp-dmac/probe.py` | the static probe of §9.1 (git-ignored artifact, parameters in §9.1); 148 checks + the image hash, all pass on the image above |

Tools: capstone 5.0.7 from `~/qemu-a6700-build/venv` for every disassembly quoted
(`artifacts/a6700-boot/analysis/cp-dmac/disasm.py`), and
`python -m tools.research.cp_image_index artifacts/a6700-boot/cp-fw/cpapp-b.bin
--base 0x108000 query callers|xref|…` for reference censuses. Address convention: image
base `0x108000`, so **VA = file offset + `0x108000`**; Ghidra, the quotes and the guest use
the same numbers. Function names are behavioural descriptions: the image is stripped.

---

## 0. Result in one table

| Question | Answer | Evidence |
| --- | --- | --- |
| DMAC base | `0xF6780000`, from `[0x011A742C]` = config `+0x190` | §2.1 [O] |
| Who reads the base | three functions load the base word directly: ISR `0x560D10`, init `0x561320`, state dump `0x561208`; `0xBD2EEC` reaches it through the stored context `0x011A729C` | §2.1 [O] |
| Status words | `+0x4C` (bank A) and `+0xA0` (bank B), read-only, bit `q` = done, bit `16+q` = abort | §2.2 [O] |
| W1C words | `+0x58` (bank A) and `+0xAC` (bank B); the CP writes `((1<<q)|(1<<(16+q)))` | §2.2 [O] |
| Issue/doorbell words | `+0x010` (bank A) and `+0x030` (bank B), written with the queue number `q` | §2.3 [O] |
| Per-queue kick | `+0x128+4q` (bank A) / `+0x168+4q` (bank B), written with `1` | §2.3 [O] |
| Per-queue slot block | `+0x200+0x200q` (bank A) / `+0x300+0x200q` (bank B), `q = 0..7`; the CP writes `+0x00..+0x20` (0x100-byte extent is [I]) | §2.3 [O] |
| Enable/mask/error words | never accessed by the CP: `+0x00C`, `+0x02C`, `+0x054`, `+0x0A8`, `+0x05C`, `+0x0B4` | §2.4 [O for absence] |
| Software table | `0x011A729C`: 12-byte header + **8** state blocks of `0x30` (not 10 slots) | §3.1 [O] |
| Descriptor/status table | `0x016AE0C0`: 8 × `0x30`, `+0x10` = timeout `0x000F4240`, `+0x00` = busy, `+0x08` = start stamp | §3.1 [O] |
| Request node | one static node at `0x016ADDF0`; `+0 channel`, `+1 queue`, `+2 bank`, `+4 len`, `+8 list PA`, `+0x18 callback`, `+0x1C ctx` | §3.3 [O] |
| Command list | buffer `0x011DFA00`, 0x60 B: ≤3 data entries + a kind-6 terminator, entry `{kind, len, src, dst}`, 0x18 stride | §4 [O] |
| Entry kinds | `1` copy, `9` last copy, `6` stop/link; the CP writes no other kind | §4.2 [O] |
| Direction signal | the **bank only**: mode/`node+2` = 1 → bank A (local→peer, `dst` is the peer), 0 → bank B (peer→local, `src` is the peer) | §5.4 [O] |
| Publish shape | one list of **three** copies: `slot 0x20`, `tail 4`, `flag 4`, in that order | §5.2 [O] |
| Publish engine | always bank A (mode 1), queue 0, 3 data entries — both the ack and the CP's own messages | §5.2 [O] |
| Pull engine | bank B (mode 0), one copy `desc+0x00 → CP payload` | §5.3 [O] |
| Windows | ack → peer **LOW** window (`ctx+0x10/+0x18/+0x20`); own message → peer **HIGH** window (send ctx) | §5.1 [O] |
| Peer addresses | 64-bit, high word `8`: `0x8_03F80020`, `0x8_03F80004`, `0x8_03F81CE8` (LOW) and `0x8_03F82020`, `0x8_03F82004`, `0x8_03F83CE8` (HIGH), all `+ idx<<17` | §6.2 [O] |
| CP payload pool | the CP names **no** `0x6_xxxxxxx` constant; that base is the AP stub's [A] choice (E9215 §3.4) | §6.4 [U]/[A] |
| Publish is synchronous | the guest blocks in `0xBD2CFA(0x019CA558)` until the DMAC completion callback `0xBD227D` signals it | §5.5 [O] |
| Doorbell is not a DMAC word | CP→AP bell is the P18.3/P18.2 GPIO latch toggle; AP→CP bell is INTID 290/289 | §7.3 [O] |
| First probe | `probe.py`: 148 static checks over the instruction bytes, words, strings and table geometry | §9.1 [O], run here |

---

## 1. Method and its limits

The decode is byte-level and complete for the addresses this document claims: every
instruction quoted was disassembled with capstone in the mode its call site uses (all of
`0x560D00..0x561440` and `0xBD2100..0xBD2FA0` are Thumb-2; `0x612934`/`0x612924` are the
ARM `memset`s the link code calls with `blx`), and every [O] claim is re-asserted by
`probe.py` against the image hash above. Three things the bytes do **not** say, and that
this document therefore does not claim:

1. the *names* of the register bits (`CCS`, `LLE`, `LIE`, …) — those come from the
   DesignWare eDMA v0 map and are [I];
2. what the silicon does between the issue write and the status bit — the model's
   execution order is [A];
3. any timing (PCIe latency, engine throughput). The only clock-dependent constant in the
   path is the guest's own `0x000F4240` timeout in the status table.

---

## 2. The register file at `0xF6780000`

### 2.1 The complete accessor census [O]

The base is a **data word** (`[0x011A742C] = 0xF6780000`, stored by the image; the
`movw/movt` scan finds no code that builds it). Three functions load it directly:

| Function | Sites | What it does with the base |
| --- | --- | --- |
| `0x560D10` (INTID 403 ISR) | `0x560D22`, `0x560D6C` | reads `+0x4C`, `+0xA0`; writes `+0x58` or `+0xAC` |
| `0x561320` (`PCIDMA_INIT`, user-init routine 2) | `0x561354` | reads it, refuses a zero base (`0x561358: cmp r3,#0` → `0x561432`), builds the 8 software state blocks, `ena_int(403)` |
| `0x561208` (state dump) | `0x56121A` | reads it only to test `!= 0`, then prints the software blocks |

A fourth consumer exists through the **stored address table**, not through the base word:
`0xBD2EEC` loads `[S+0x04] = 0x011A729C` (`0xBD2EFC: ldr r5,[r1,#-0x8]`) and then
`[r5,#0x190]` (`0xBD2F40`, `0xBD2F5A`) to write the kicks, the slot blocks and the issue
words of §2.3. That is the only **writer** of the DMAC window in the whole image.

Consequence for the machine today: `sony-a6700-cp.c:717` maps `0xF6780000` (4 KiB) as
`cp_create_regs(..., false)`, i.e. plain storage whose writes read back verbatim. A DMAC
model has to *replace* that window's behaviour, not add a second one beside it (§9).

### 2.2 Status and clear: `+0x4C` / `+0x58`, `+0xA0` / `+0xAC` [O]

The ISR `0x560D10`:

```
0x560D22  ldr.w r0,[r6,#0x190]   ; DMAC base
0x560D26  ldr   r1,[r0,#0x4c]    ; bank A status  -> [sp+0x14]
0x560D28  ldr.w r2,[r0,#0xa0]    ; bank B status
0x560D2C  orrs.w r0,r2,r1
0x560D34  bne   0x560D3E         ; both zero -> fall through to adr r0,#0x1c0 =
                                  ;   "read stat false : DMAWR[%d] DMARD[%d]"
0x560D3E  movw r4,#0xe0c0
0x560D42  mov.w sl,#0x10001      ; channel 0 mask = done bit 0 | abort bit 16
0x560D46  add.w r8,sp,#0x1c      ; log buffer
0x560D4E  movs r5,#0            ; channel index
0x560D50  movt r4,#0x16a        ; r4 = 0x016AE0C0 (status table)
0x560D54  ldr r0,[sp,#0x18]      ; r0 = A|B
0x560D56  ands.w r0,r0,sl
0x560D5A  beq.w  0x560EDE        ; this channel idle -> next
0x560D60  tst.w  sl,r1           ; is the bit from bank A?
0x560D64  mov.w  r1,#0x58
0x560D68  it     eq
0x560D6A  moveq  r1,#0xac        ; no -> clear bank B instead
0x560D70  cmp.w  r0,#0x10000     ; abort half?
0x560D74  str.w  sl,[r2,r1]      ; W1C
...
0x560EDE  add.w fp,fp,#0x30
0x560EE2  adds  r5,#1
0x560EE4  lsl.w sl,sl,#1         ; next channel's bits
0x560EE8  cmp.w fp,#0x180        ; 8 descriptors
0x560EEC  bne.w 0x560D54
```

So the status word is `{done bits 0..7, abort bits 16..23}` and the clear is
write-1-to-clear **with the same mask**. Three details that matter to a model:

1. The clear value is **not** the constant `0x00010001`; it is `0x10001 << q` for the
   channel being handled. A model that only accepts `0x00010001` will fail on channel ≥ 1.
   For queue 0 — the only queue the link uses — both forms coincide, which is why the
   earlier decode could record the constant `0x00010001` (A6700_CP_AP_LINK.md §1.2) and
   still be right for every observed access.
2. **Only one bank is cleared per channel per ISR pass** (`tst sl,statusA` picks one clear
   register). If a model sets bit `q` in `+0x4C` **and** `+0xA0` before the ISR runs, the
   second bank's bit survives and the ISR must be entered again. A model should therefore
   raise one bank's completion at a time, and keep INTID 403 asserted while any status bit
   is still set.
3. An abort is `bit 16+q`, and it makes the ISR return `-1` after logging
   `ERROR:pcie_%s:DMA#%d:abort` (`0x560F24`); the `%s` operand is
   `[0x011A7434] = 0x00F2C0EB`, which resolves to the two-byte "i" at `0xF2C0EA` — a
   rodata collision, not a driver name. Cosmetic, but it proves the operand is a data word
   and not a string table entry [O].

Interrupt line: INTID **403**, level, core 0. Two independent static identifications:
the config word `[0x011A7428] = 0x193` handed to `ena_int` at `0x5613BE..0x5613C2`, and the
INTNO table entry `0xE8C288` = `{0x193, 0, handler 0x560D11, attr 0 (level), 0xFFFFFFE1,
pid 1, affinity 1}`.

### 2.3 The writer path: kicks, slot blocks, issue [O]

`0xBD2EEC(S)` programs one queued node. `S` is a state block (§3.1); `S+0x18` is the node
currently owned by the hardware.

```
0xBD2F2E  ldrb r0,[r0,#2]        ; node+2 = bank byte
0xBD2F30  cmp  r0,#1
0xBD2F34  beq  bank A:  r1 = &S+0x20   (kick A, slot A)
0xBD2F4E  else bank B:  r1 = &S+0x28   (kick B, slot B)
0xBD2F3A/54  bl 0xBD2F62(node, &kick)   ; program the slot, then write 1 to the kick
bank A: 0xBD2F3E  ldr r0,[r4]           ; r0 = [S+0x00] = queue q
        0xBD2F40  ldr.w r1,[r5,#0x190]  ; DMAC base
        0xBD2F44  str r0,[r1,#0x10]     ; ISSUE bank A = q
bank B: 0xBD2F58  ldr r0,[r4]
        0xBD2F5E  str r0,[r1,#0x30]     ; ISSUE bank B = q
```

`0xBD2F62(node, &kick)`:

```
0xBD2F62  ldr r2,[r1]            ; r2 = kick address (base+0x128+4q or base+0x168+4q)
0xBD2F66  str r3(=1),[r2]        ; KICK = 1
0xBD2F68  ldr r0,[r0,#0x18]      ; the node
0xBD2F6A  ldr r1,[r1,#4]         ; slot block (base+0x200+0x200q or base+0x300+0x200q)
0xBD2F6C  ldr r2,[r0,#4]         ; node+4 = len
0xBD2F6E  cbz r2, 0xBD2F88       ; len == 0 -> linked-list mode
list mode: 0xBD2F88  ldrd r0,r2,[r0,#8]   ; node+8 = list PA (64-bit)
           0xBD2F8C  str r0,[r1,#0x1c]    ; llp_lo
           0xBD2F8E  str r2,[r1,#0x20]    ; llp_hi
           0xBD2F90  mov.w r0,#0x300      ; control = 0x300
inline mode (not used by this link):
           0xBD2F70  str r2,[r1,#8]       ; transfer_size = len
           0xBD2F72  movs r2,#8
           0xBD2F74  str r2,[r1]          ; control = 8
           0xBD2F76/7A/7C/82             ; sar_lo/hi (node+8/+0xC), dar_lo/hi (node+0x10/+0x14)
0xBD2F94  str r0,[r1]            ; control last
```

Slot-block field map (both banks; the CP touches offsets `0x00..0x20` only; the 0x100-byte
extent per queue is [I] from the DW map), cross-checked with the AP-side kernel's identical
`dma_start` (E9215 §3.4, AP note §1.1):

| Offset | Written by the CP | Meaning |
| --- | ---: | --- |
| `+0x00` | `0x300` (list) or `8` (inline) | control / command word — written **last** |
| `+0x08` | `len` | transfer size (inline mode only) |
| `+0x0C`/`+0x10` | `node+8`/`node+0xC` | sar (inline mode) |
| `+0x14`/`+0x18` | `node+0x10`/`node+0x14` | dar (inline mode) |
| `+0x1C`/`+0x20` | `node+8`/`node+0xC` | llp — physical address of the command list (list mode) |
| other | — | never written or read by the CP |

The CP always uses list mode: the node it builds has `+4 = 0` (§3.3), so the inline branch
at `0xBD2F6E` is never taken on any decoded path [O]; a model should still refuse an
inline programming it cannot interpret rather than half-execute it.

### 2.4 What the CP never touches, and the 16-vs-8 channel question

The complete role map, with the CP's access on this image. The *roles* are [I] from the
DesignWare eDMA v0 layout (E9215 §3.4, AP note §1.4); the *access* column is [O] from the
census of §2.1:

| Word | Role [I] | CP access [O] |
| --- | --- | --- |
| `+0x00C` / `+0x02C` | write/read engine enable | **never** |
| `+0x010` / `+0x030` | write/read doorbell (issue = queue) | written with `q` (`0xBD2F44`/`0xBD2F5E`) |
| `+0x04C` / `+0x0A0` | write/read interrupt status (done, abort) | read (`0x560D26`/`0x560D28`) |
| `+0x054` / `+0x0A8` | interrupt mask | **never** |
| `+0x058` / `+0x0AC` | interrupt clear (W1C) | written with the channel mask (`0x560D74`) |
| `+0x05C` / `+0x0B4`+`+0x0B8` | error status detail | **never** |
| `+0x090` / `+0x0C4` | linked-list error enable | **never** |
| `+0x128+4q` / `+0x168+4q` | per-queue power/status enable (written `1`) | written (`0xBD2F66`) |
| `+0x200+0x200q` / `+0x300+0x200q` | channel slot block (0x100 B) | written (`0xBD2F62`), never read |

So the file has exactly **one W1C pair**, **one status pair**, **one issue pair**, and the
only "enable" the firmware uses is the per-queue kick; the engine enable itself is never
written. A model must therefore treat "engine enabled" as its reset state, must not invent
an enable gate (a guest that never opens one would deadlock), and should log any write to
an unmodelled word and fail closed (§8, C14).

The AP kernel's `pcidma_init` fills register triples for **8 queues** per bank
(`ch <= 4`, `q <= 7` in `pcidma_transfer_async`), and the CP's init loop runs exactly 8
iterations (`cmp r6,#0x20` with `r6 += 4`). The DW eDMA v0 has 16 channels [I]; only the
first 8 are walked by this firmware, so a model needs `q = 0..7` and must refuse
`q = 8..15` (no status bit would ever be cleared for them).

### 2.5 Correction: the table is 8 × 0x30, not 10 slots

`0x016AE0C0` is written by the init loop `0x56137E..0x5613BC` (8 iterations, `r1 += 0x30`)
and walked by the ISR with `fp < 0x180` (`0x560EE8`) and by the dump with
`r8 < 0x18C` step `0x30` (`0x5612C6`). 8 × 0x30 = 0x180. The four link tables are laid
out back to back in `.bss`, which fixes the size without reading a loop bound:

```
0x016ADE20 + 2*0x58 = 0x016ADED0   (mode 1 ring contexts)
0x016ADED0 + 2*0x58 = 0x016ADF80   (send contexts, 2*0xA0)
0x016ADF80 + 2*0xA0 = 0x016AE0C0   (DMAC status/state table, 8*0x30)
0x016AE0C0 + 8*0x30 = 0x016AE240   (first word after the table)
```

The `INTID`/base/PHY words are the tail of a **different** table (`0x011A729C`, §3.1), not
of this one. There is no 10-slot user of `0x016AE0C0` in the image; `probe.py` asserts the
8-slot geometry and the tiling above.

---

## 3. The software side

### 3.1 `0x011A729C`: one 0x19C context, eight state blocks [O]

`0x561320` (`PCIDMA_INIT`) fills it as one structure:

| Range | Content | Instruction |
| --- | --- | --- |
| `+0x000` | `0` | `0x561372 strd 0,0x5F,[r8]` |
| `+0x004` | `0x5F` — the lock id used with `0x5E2088`/`0x5E21D8` | same |
| `+0x008` | open flag; set to `1` by `0x561048` (channel open) | `0x5610D2 str r0(=1),[r6]` |
| `+0x00C + 0x30*i` | 8 state blocks, `i = 0..7` | `0x5613B4 adds r1,#0x30` |
| `+0x18C` | `0x193` = INTID 403 | `0x5613BE`, §2.2 |
| `+0x190` | `0xF6780000` | `0x561354` |
| `+0x194` | `0xF11C0000` (PHY, never accessed) | data word |
| `+0x198` | `0x00F2C0EB` — the abort log's `%s` operand | §2.2 |

State block `S(i) = 0x011A72A8 + 0x30*i` (i.e. `0x011A729C + 0xC + 0x30*i`):

| Offset | Value at init | Used as |
| --- | --- | --- |
| `+0x00` | `i` | queue number `q` in the issue word and in the abort/isr log |
| `+0x04` | `0x011A729C` | pointer back to the context (the DMAC base is `[+4]+0x190`) |
| `+0x08` | `0x60 + i` | lock id for the submit path |
| `+0x0C` | `S+0x0C` | list anchor: **next** (points at the head node's link pair; itself when empty) |
| `+0x10` | `S+0x0C` | list anchor: **prev** (tail link) |
| `+0x14` | `0` | queued-node count |
| `+0x18` | `-1` | node owned by the hardware (`0` = none, `-1` = before the channel open) |
| `+0x1C` | `0` | never read or written by the decoded paths |
| `+0x20` | `base+0x128+4i` | bank A kick address |
| `+0x24` | `base+0x200+0x200i` | bank A slot block |
| `+0x28` | `base+0x168+4i` | bank B kick address |
| `+0x2C` | `base+0x300+0x200i` | bank B slot block |

A queued node carries its `{next, prev}` link pair at `node+0x20`/`node+0x24`; the submit
inserts at the anchor's tail (`0x560FE2..0x560FF8`) and the dequeue `0xBD2EF4..0xBD2F10`
unlinks from the anchor's head and moves the node into `+0x18`. The list is a
circular doubly-linked list anchored inside the state block — the reading that matters for
a model is only "does `+0x18` name a node the hardware has not finished", because that word
gates the next submit (`0x560FFA`).

`0x561048(ch, dir)` (only `(0, 1)` is called, from `0x55E8DC`) refuses `ch >= 1`
(`0x561056 cmp r6,#1` / `0x561058 blt` → the log at `0x5611A8`
`(PCIEDMAC_ERR)%s: illegal pci_ch:%d`), takes the `+0x004` lock, sets `+0x008 = 1`, and
then walks the eight blocks calling `0xBD2EEC` on each (`0x56113C..0x561168`). For an
empty list that call takes `0xBD2F48`: `[S+0x18] = 0`. **That is what makes the first
submit legal** — until the open runs, `[S+0x18] = -1` blocks the submit path at
`0x560FFA`/`0x560FFC`. The `-1` sentinel is [O]; the reading "the channel is open" is [I].

Caveat [O]: `0x561048` indexes its context with `0x11A729C + 0x19C*ch`
(`0x561090 mla r6,r1,r0,r8`, `r0 = 0x19C`), which for `ch = 1` would land at
`0x011A7438`, past the config words. Because no call site passes `ch = 1`, the 0x19C
stride is unexercised and must not be modelled for `ch = 1`; the state blocks are indexed
by `0x30*i` and that is the layout the ISR and the submit path actually use.

### 3.2 The status/timing table `0x016AE0C0`

Written by `0x561320` (`0x561348..0x561350`: four zero dwords, then
`strd 0x000F4240, 0, [+0x10]`), read and updated by the ISR:

- `+0x00`: "a transfer has been issued" flag; `0xBD2EEC` sets it to `1` together with
  `+0x08` = the current timestamp (`0xBD2F18..0xBD2F2A`), the ISR clears it to `0` after
  logging (`0x560E62`).
- `+0x04`: transfer counter (`0x560DC2: ldr r2,[r4,#4]; add r2,#1; str`).
- `+0x08`/`+0x0C`: start timestamp (64-bit, from `0x5F976C`).
- `+0x10`/`+0x14`: accumulated time, compared against `0x000F4241`
  (`0x560E3C`) to pick the "slow" log (`0x5F8BE8`) or `0x5F6DEC`.

This is guest RAM, not MMIO: a model must never touch it, and no completion decision may
depend on it [O].

### 3.3 The request node `0x016ADDF0` [O]

`0xBD21A8` builds one static node per submit and immediately hands it over. Fields
written, in order:

| Offset | Value | Instruction |
| --- | --- | --- |
| `+0x00` | `0` (idle flag, validated `== 0` by `0x560F62`) | `0xBD2246 strb r1(#0)` |
| `+0x01` | `0` = queue/channel (validated `<= 7` by `0x560F68`) | `0xBD2248 strb r1` |
| `+0x02` | mode: `1` when the mode argument is 1, `0` when it is 0, unchanged otherwise | `0xBD2226..0xBD2232` |
| `+0x04` | `0` = linked-list mode | `0xBD224A strd r1(=0),sb,[r0,#4]` |
| `+0x08` | `0x011DFA00` = list address | same |
| `+0x0C` | `0` | same |
| `+0x10` | `0` | `0xBD224E strd 0,0,[r0,#0xc]` |
| `+0x14` | `0` | same |
| `+0x18` | `0x00BD227D` = completion callback | `0xBD2252 strd 0,r2,[r0,#0x14]` |
| `+0x1C` | `0` = callback context | `0xBD2256 str r1,[r0,#0x1c]` |

The submit `0x560F54` validates (`+0 == 0`, `+1 <= 7`, `+0x18 != 0`, and for `len == 0`
that bit 2 of byte `+8` is set — `0x560F72..0x560F76` `ldrb r1,[r4,#8]; lsls r1,#0x1d`,
i.e. an 8-byte-aligned list), then links the node's `{next, prev}` pair at `node+0x20` into
the state block's anchor at `S+0x0C`/`S+0x10`, increments `S+0x14`, and calls `0xBD2EEC`
only when `[S+0x18] == 0`. Those are the same four validations the AP kernel applies
(`pciedma_transfer_async`, E9215 §3.4), which is a strong cross-check that this is the same
driver family on both sides.

Callback `0xBD227C` is `movw r0,#0xa558; movt r0,#0x19c; b 0xBD2D58` — it signals the wait
object at `0x019CA558`. The ISR invokes it as `callback(ctx)` through
`0x560E66..0x560E72` (`[node+0x18]`, `[node+0x1C]`).

---

## 4. The command list

### 4.1 Builder `0xBD21A8(list_out, count, mode)` [O]

```
0xBD21B0  cmp r1,#3 ; 0xBD21BC it hs ; 0xBD21BE movhs r1,#3   ; at most 3 data entries
loop i = 0..count-1 (entry stride 24 = 0x18, source record stride 0x18):
0xBD21CE  str.w 1,[list + 24i]                  ; kind = 1
0xBD21DA  ldr r4,[src+0x10]                     ; len
0xBD21E0  strd rec[0x00],rec[0x04] -> [list+24i+8]    ; src (64)
0xBD21E8  strd rec[0x08],rec[0x0C] -> [list+24i+0x10] ; dst (64)
0xBD21F6  movs r0,#9 ; 0xBD21FA str r0,[last entry]   ; last data entry kind = 9
0xBD21F8  movs r1,#6 ; 0xBD2202 str r1,[list + 24*count] ; link element kind = 6
0xBD220C  strd 0,list,[link+4]                  ; +4 = 0, +8 = llp_lo (the list base)
0xBD2210  strd 0,0,[link+0xc] ; 0xBD2214 str 0,[link+0x14]   ; llp_hi and tail words 0
0xBD2218  blx 0x5FA164                          ; cache clean (D-cache to PoC)
0xBD2258  bl 0x560F54                           ; submit
```

The cache clean is load-bearing for a model that reads the list out of guest RAM: the
guest expects the hardware to see the cleaned bytes, so a model that reads CP DRAM
directly sees the same bytes either way, but a model that inspects the *line state* (or a
future cache model) must treat `0x5FA164` as the publish point of the list [O for the
call; I for the effect].

### 4.2 Entry and list layout [O, cross-checked with pcie-if]

| Offset | Field | CP writer | AP writer (pcie-if, E9215 §3.4/AP note §1.2) |
| ---: | --- | --- | --- |
| `+0x00` | kind/control | `1` / `9` | `1` / `9` |
| `+0x04` | length | `rec[0x10]` | `len` |
| `+0x08` | source (64) | `rec[0x00..7]` | `src_lo`, `src_hi` |
| `+0x10` | destination (64) | `rec[0x08..0xF]` | `dst_lo`, `dst_hi` |
| stride | `0x18` | `0x18` | `0x18` |

List element `count` is the link element: `{kind 6, 0, llp_lo, llp_hi, 0, 0}` with
`llp = list base`. The buffer is `0x011DFA00`, 0x60 bytes (3 × 0x18 + 0x18) — the same
size the AP allocates (`pcie-if` `.bss+0x540+0x40`, 0x60 B). Kinds: **`1` and `9` are
copies** (9 additionally marks "last data element"), **`6` is the stop/link element** and
is not a copy. The control-bit names (`CB`/`LIE`/`TCB`/`LLP`/`CCS`/`LLE`) are [I] from
the DW eDMA v0 map; the numbers themselves are [O].

### 4.3 Consumer

There is no software consumer of the list in `cpapp-b.bin`. The guest builds it, submits
it, and blocks; the list is consumed by the hardware engine, and the guest sees only the
status bit and its own callback. This is the single most important structural fact for a
CP-side model: **the list is a device input, not a guest queue**. The guest's only
handles on it are the three register writes of §2.3 and the kick ordering.

---

## 5. The ring-publish path

### 5.1 Which context carries which peer address [O]

`0xBD2706(ctx, ch, mode)` (called twice per channel by `0xBD26C8`) fills a ring context
`0x016ADE20 + 0x58*ch` (mode 0) or `0x016ADED0 + 0x58*ch` (mode 1). The peer words are
built as **64-bit pairs with high word 8**:

```
0xBD2710  add.w r5,r2,r1,lsl #1     ; idx = mode + 2*ch
0xBD2718  mov.w r6,#0x3f80000
0xBD272E  add.w r6,r6,r5,lsl #17    ; local page
0xBD2744  adds.w lr,r1,#0x1c        ; lr = 0x03F80004+idx<<17 + 0x1C = 0x03F80020+idx<<17
0xBD2750  strd lr,ip,[r4,#0x10]     ; ctx+0x10 = peer LOW slot 0 (64, hi = 8)
0xBD275C  stm.w ip,{r1,r2,r3}       ; ctx+0x18 = peer LOW tail (64), ctx+0x20 = peer LOW flag lo
0xBD2760  strd r0,r6,[r4,#0x24]     ; ctx+0x24 = peer LOW flag hi = 8, ctx+0x28 = local page
```

`0xBD2822` fills the **send** context `0x016ADF80 + 0xA0*ch` with the **HIGH** window
triple instead: `movw r1,#0x2004` (`0xBD28A4`) → tail, `adds.w r4,r2,#0x1c`
(`0xBD28C2`) → slot 0 = `page+0x2020`, `movw r1,#0x3ce8` (`0xBD28B6`) → flag
`page+0x3CE8`, each `+ idx<<17` and with `8` in the high word.

| Context | Peer slot 0 | Peer tail | Peer flag | local page |
| --- | --- | --- | --- | --- |
| ring `0x016ADE20` / `0x016ADED0` (+`0x58*ch`) | `+0x10` = `0x8_03F80020+idx<<17` | `+0x18` = `0x8_03F80004+idx<<17` | `+0x20`/`+0x24` = `0x8_03F81CE8+idx<<17` | `+0x28` |
| send `0x016ADF80` (+`0xA0*ch`) | `0x8_03F82020+idx<<17` | `0x8_03F82004+idx<<17` | `0x8_03F83CE8+idx<<17` | [U] offset |

The ring context's field offsets are [O] (`0xBD2744..0xBD2760`). The send context builds
the same three addresses (`0xBD28A4` tail, `0xBD28C2` slot, `0xBD28B6/0xBD28CE` flag, each
`+ idx<<17`, high word `8` at `0xBD28DA`) but stores them through a moving pointer into
the 0xA0 block and its 0x48-byte sub-blocks (`0xBD28A8..0xBD28EA`); **only the addresses
are load-bearing, their offsets inside the send context are [U]** (`A6700_CP_AP_LINK.md`
§2.6 records the same addresses without offsets).

The LOW window is the **ack** target (one 32-byte record + the AP's producer index + the
AP's flag); the HIGH window is the **CP's own message** target (descriptor + tail + flag).
Both are published with the same three-copy list; only the context differs [O].

### 5.2 The three copies, in order [O]

Ack (`0x55FB`), called as `bl 0xBD22F0(list, 3, 1)` at `0x55FBAA`:

1. `len = 0x20` (`0x55FB6E movs r2,#0x20`, stored at `record+0x10`): the 32-byte record is
   copied from the CP's own `page+0x3CE4` (the receive index word — the copy starts *at*
   the index, which is why the AP's ack consumer only reads `+0x00` and `+0x14`);
2. `len = 4`: the CP's receive index → the peer's LOW tail;
3. `len = 4`: the const `1` (`page+0x3CE0`) → the peer's LOW flag.

Own message (`0x56016C`), called as `bl 0xBD22F0(list, 3, 1)` at `0x5603A0`: the same three
shapes with the descriptor source, the CP's send index (`page+0x1CE4`, advanced mod 62 at
`0x5602BC..0x560320`) and the const `1` (`page+0x1CE0`), and destinations from the **send**
context (HIGH window).

The list is ordered slot → tail → flag by construction: the builder preserves entry order,
and the engine executes a linked list in order. A descriptor is therefore never visible
without its tail and flag, and the tail is never advanced before the descriptor — the same
invariant the AP endpoint enforces atomically (E9225 §3.9/§5.5).

### 5.3 The pull and the sync write-back [O]

The receive path calls the single-entry wrapper `0xBD2288` twice:

| Site | `mode` arg | `node+2` | bank | list | peer operand |
| --- | ---: | ---: | --- | --- | --- |
| `0x55F77A` | `0` (`0x55F76C str r3(=0),[sp,#4]`) | 0 | **B** (read) | 1 entry | `src` = the 64-bit address packed from bytes at `fp` |
| `0x55FA00` | `1` (`0x55F9F2 str r3(=1),[sp,#4]`) | 1 | **A** (write) | 1 entry | `dst` = the same packed address |

The mode→bank and the pair swap are [O]; that the packed value is the descriptor's
`+0x00` payload address is [I] (it matches the AP side's bank-B pull `0xd54`:
`desc+0x00 → PA(msg)`, E9215 §3.4).

`0xBD2288` swaps the operand pair for mode 0, which is exactly the direction swap the AP
kernel's `pcieif_dma_execute(a,b,len,dir)` performs (`dir == 0` stores `{src=b, dst=a}`).
The 64-bit operand is the descriptor's `+0x00` payload address (the AP side's bank-B pull
`0xd54`: `desc+0x00 → PA(msg)`), so:
**bank B writes into CP DRAM at an address the peer supplied, and bank A writes into the
peer page**. That is the whole trust boundary (§8, C9/C10).

### 5.4 Direction is the bank, and the mode is the bank [O]

Six independent statements agree:

| Signal | Value | Bank |
| --- | --- | --- |
| `0xBD21A8`/`0xBD2288` mode arg | `1` | A (write; `dst` is the peer) |
| node `+0x02` | `1` | A |
| `0xBD2F30 cmp r0,#1` | taken | A |
| kick | `+0x128+4q` | A |
| slot block | `+0x200+0x200q` | A |
| issue / status / clear | `+0x010` / `+0x04C` / `+0x058` | A |
| mode `0` / node `+0x02 == 0` | — | B: `+0x168+4q`, `+0x300+0x200q`, `+0x030`, `+0xA0`, `+0xAC` |

and the AP kernel applies the identical mapping (E9215 §3.4). The **link never uses bank
B for a ring write**: ack and own-message publishes are both mode 1 at
`0x55FBAA`/`0x5603A0` [O]. Bank B appears only in the payload pull.

### 5.5 The publish is synchronous, and that is the model's hard requirement [O]

`0xBD22F0` and `0xBD2288` both end in `bl 0xBD2CFA(0x019CA558)`, an unbounded wait. The
object is initialised by `0xBD217A` (called from `0x55E8BA`, `0xBD2CAA(0x019CA558)`),
signalled on the submit error path (`0xBD2268`), and signalled on the success path **only**
by the DMAC completion callback `0xBD227D`. So the CP's send thread and receive-ack path
**cannot proceed** unless the DMAC reports completion through INTID 403. A model that
"performs the copy" without setting the status bit and raising the line converts the
publish into a permanent block (the same class of failure as E9214 §3.1's un-cleared
status, but on the CP side).

`0x019CA564` is the lock around the whole submit (taken `0xBD2E5E`, released `0xBD2E64`);
`0x019CA558` is the done object. Neither is a ring word.

---

## 6. Address spaces

### 6.1 CP local [O]

CP DRAM is `[0, 0x10000000)` (`sony-a6700-cp.c:647-656`, `cp_ram[0]`), identity-mapped:
the image's `.data`/`.bss` at `0x011xxxxx` and the four ring pages at
`0x03F80000..0x03FFFFFF` are all guest DRAM addresses, and the CP's DMA operands use them
unchanged. `0x011DFA00` (the list) is therefore also the physical list address the engine
is given (`+0x1C`/`+0x20` of the slot block). This is [O] for the machine mapping and [I]
for the silicon (an identity mapping is assumed, not proven).

### 6.2 Peer [O]

Every peer operand is a 64-bit value whose **high word is 8**: `0x8_03F80000 + …`. It is
built as two words with an explicit `adc #8` (`0xBD2758`, `0xBD28DA`), so the `8` is not
an artefact of a shift. The four pages are `0x8_03F80000 + idx<<17`, `idx = 0..3`.

### 6.3 The AP mirror [O base, A delta]

The AP's copy of the same page is `0x403F80000 + idx<<17` (E9215 §3.3:
`(0x201FC + 2*ch + mode) << 17`). The difference is exactly `0x4_00000000` — bit 34 →
bit 35. **No code on either side performs that subtraction**; it is the model's
translation, and the "one 0x4_00000000 offset" statement is [A]. What is [O] is that the
two pages must be two memories: a single shared buffer is the self-acknowledging loopback
E9215 §8 recorded.

### 6.4 The payload pool `0x6_00000000+` [U in the CP, A in the AP]

The AP stub keeps the CP payload space at `0x6_00000000 + idx*0x400000` (E9215 §3.4, [A],
"the number is not load-bearing because the shadow is a separate buffer"). **No code in
`cpapp-b.bin` constructs a `0x6_xxxxxxx` address** on any decoded path: the CP's own
messages live in its DRAM and their descriptor `+0x00` is the guest's message address
([O] for the CP's operands in §5; [U] for what the AP is expected to accept). A CP-side
model must not assume the pool base; it must resolve whatever `desc+0x00` says as a CPU
address space operand and refuse what it cannot place.

### 6.5 The descriptor is opaque to the transport [O]

The 32 bytes at the peer slot are copied verbatim from the guest's message header
(`+0x00` payload PA, `+0x08` len, `+0x0C` dst qid, `+0x10` src qid, `+0x14` status,
`+0x18` waiter — E9215 §3.2). The CP's ack record is the 32 bytes starting at its own
`page+0x3CE4`, again verbatim. A model must never rewrite a field, and must never invent
a payload address.

---

## 7. What the CP-side link device must intercept, generate, and leave alone

### 7.1 A bank-A publish (ack or own message)

| # | Guest action (all [O]) | Model action |
| --- | --- | --- |
| 1 | write `1` to `+0x128+4q` (kick A) | record "queue q armed"; no transfer yet |
| 2 | write `llp` lo/hi to slot `+0x200+0x200q` `+0x1C`/`+0x20` | latch the list address (a 64-bit CP DRAM PA) |
| 3 | write `0x300` to slot `+0x00` (control, last) | mark the slot armed; still no transfer |
| 4 | write `q` to `+0x010` (issue A) | **execute the list now** (§7.4) |
| 5 | — | set bit `q` of `+0x4C`, assert INTID 403 (level) |
| 6 | ISR `0x560D10` reads/clears, wakes the guest | guest-only |

Must not: read the guest's `0x019CA558` (wait object), write `0x019CA570`
(`snd_init_done`), write the ring indices, or reorder the three copies.

### 7.2 A bank-B pull

| # | Guest action | Model action |
| --- | --- | --- |
| 1 | write `1` to `+0x168+4q` (kick B) | record arming |
| 2 | write `llp` lo/hi to slot `+0x300+0x200q` `+0x1C`/`+0x20` | latch |
| 3 | write `0x300` to slot `+0x00` | mark armed |
| 4 | write `q` to `+0x030` (issue B) | execute the 1-entry list: `src` is the **peer** address, `dst` is CP DRAM |
| 5 | — | set bit `q` of `+0xA0`, assert INTID 403 |

The peer `src` is a CPU address supplied by the *AP's* descriptor (`desc+0x00`; the CP
packs it out of the received record at `0x55F73C..0x55F772`, so the statement that this
operand *is* `desc+0x00` is [I], while the bank/mode and the byte positions are [O]). The
model serves it from its peer shadow; a request it cannot place is an abort (§8, C11),
never a zero fill.

### 7.3 A doorbell

Nothing in the DMAC. The CP→AP bell is the guest's `0xBD2380(ch)` toggling the P18.3
(ch 0) / P18.2 (ch 1) output latch through `+0x44`/`+0x48` of `0xF102F000` — a GPIO write,
observed by the GPIO model as a latch transition (A6700_CP_AP_LINK §1.4/§5.1). The AP→CP
bell is an INTID 290/289 edge into the CP GIC. A DMAC model must not raise a bell, and a
bell must not be derived from a status bit: the guest calls `0xBD2380` after the DMA
completes (`0x55FC52`), so the *order* is DMA-completion → guest ISR → guest bell call.

### 7.4 The list executor (normative for any implementation)

```
for each entry at list + 0x18*i, i = 0.. :
    kind = u32 at +0x00
    if kind == 6:                       # link element: stop, no copy
        stop
    if kind not in {1, 9}:              # not produced by this firmware
        abort(queue)                    # C12
    len  = u32 at +0x04
    src  = u64 at +0x08
    dst  = u64 at +0x10
    if len == 0 or len > 0x100000: abort(queue)
    resolve src and dst to (local | peer | invalid)
    if bank A: src must be local, dst must be peer   # else abort
    if bank B: src must be peer,  dst must be local  # else abort
    copy len bytes
    if kind == 9: break                 # last data element
```

`0x100000` is the AP's own bound for a pulled payload (E9215 §3.2, `osal_msg_size`
1..0x100000) and the CP's send core bound is `len <= 0x1000` (`0x5591AE`); either is a
safe upper bound for a copy, and a larger `len` in a list is a refusal, not a clamp.

### 7.5 Guest-only, and must stay guest-only

- the list build (`0xBD21A8`), the record layout, the kind numbers, the cache clean;
- the descriptor content and its `payload PA`;
- the slot/tail/flag arithmetic, the 62-slot modulo, the 61-outstanding bound;
- `snd_init_done` (`0x019CA570`), the `P17.2` sample, the INTID 290/289 handlers;
- the ISR (`0x560D10`) walk, the W1C, the per-node callback, the `0x019CA558` wait;
- the message routing (`0x5595D0` and its public-id rule) and every qid decision.

---

## 8. Minimal testable contract

A model is conformant if C1-C16 hold; each is written so an assertion can be attached.

| # | Requirement | Label |
| --- | --- | --- |
| C1 | Reset: `+0x4C`, `+0xA0`, `+0x58`, `+0xAC`, `+0x010`, `+0x030`, every kick and every slot word read **0**. A model that has done nothing looks idle. | [O] reset semantics, [A] for the rest of the file |
| C2 | A W1C write to `+0x58` clears exactly the written bits of `+0x4C`; the same to `+0xAC`/`+0xA0`. The clear value is **never stored**. Accept any mask of the form `(1<<q)|(1<<(16+q))`, and `0x00010001` as its `q = 0` instance. | [O] §2.2 |
| C3 | A read of `+0x4C`/`+0xA0` returns the current done/abort bits; bit `q` = done, bit `16+q` = abort; bits 8..15 and 24..31 read 0. | [O] for 0..7 / 16..23, [I] beyond |
| C4 | Any write to a word other than `{+0x010, +0x030, +0x04C, +0x058, +0x0A0, +0x0AC, +0x128+4q, +0x168+4q, +0x200+0x200q .. +0x200+0x200q+0xFF, +0x300+0x200q .. +0x300+0x200q+0xFF}` for `q = 0..7` is refused visibly (log + no state change). Reads of unmodelled words return 0 and are logged once. | [O] census §2.1/§2.4 |
| C5 | Kick (`+0x128+4q` / `+0x168+4q`) writes are stored as 1-bit "armed" state and never trigger a transfer by themselves. | [O] §2.3 ordering |
| C6 | The slot-block control word `+0x00` is written **last** by the guest; a transfer starts only on the issue write (`+0x010`/`+0x030`). A model must not start on the control word, the kick, or the `llp`. | [O] §2.3 |
| C7 | List mode is `control == 0x300`; then `llp` (`+0x1C`/`+0x20`) is the list address. `control == 8` is the inline form the link never uses; a model may implement it or refuse it, but must not half-execute it. | [O] |
| C8 | The executor follows §7.4 exactly: kinds 1/9 copy, 6 stops, anything else aborts; entries in order; at most 3 data entries are ever produced, but the executor must not rely on that bound. | [O] §4 |
| C9 | Bank A: every `dst` must resolve into the peer page set (`0x8_03F8xxxx`, `idx = 0..3`); every `src` must be CP DRAM. A `dst` inside CP DRAM is a refusal (loopback), and `src` inside the peer space is a refusal. | [O] operands, [A] refusal rule |
| C10 | Bank B: every `src` must resolve into the peer space and every `dst` into CP DRAM `[0, 0x10000000)`. A `dst` that overlaps the ring pages, the list buffer, the contexts or the DMAC tables is refused and logged. | [O] operands, [A] refusal rule |
| C11 | An unplaceable operand or a refused list sets bit `16+q` of the bank's status word and raises INTID 403 — it never copies partially and never zero-fills. | [A] (the CP only reads the bit) |
| C12 | Completion: set bit `q` of `+0x4C` (bank A) or `+0xA0` (bank B), then assert INTID 403 if it is not already asserted. One bank per completion, so a single ISR pass clears it (§2.2 item 2). | [O] ISR shape, [A] assert timing |
| C13 | The model performs the copies at issue time (synchronous), with no interleaving of two lists: the guest serialises submits with `0x019CA564` and the in-flight node word, so a second issue while one is outstanding is a model error and must be refused, not queued twice. | [O] serialisation, [A] synchronous execution |
| C14 | The engine enable/mask/error words (`+0x000`, `+0x00C`, `+0x02C`, `+0x054`, `+0x0A8`, `+0x05C`, `+0x0B4`, …) are not required and must not be invented: a write there is logged as unmodelled; a modelled "enable gate" that the guest never opens would deadlock. | [O] absence |
| C15 | `q` is `0..7`. `q` outside that range, `idx > 3`, a `(ch, mode)` outside the four pages, or a peer address whose high word is not `8` is refused. | [O] bounds |
| C16 | The model never writes guest RAM words the guest owns: `0x019CA558`, `0x019CA564`, `0x019CA568/6C/70`, the four page indices/flags, and the `0x016AE0C0` table. | [O] §3.2, §5 |

Two whole-machine invariants worth asserting in a run: (i) `0x019CA558` is signalled only
from the guest's own callback; (ii) each state block's `+0x18` returns to 0 after a
completed list — done by the *ISR's* own `0xBD2EEC` call at `0x560EA0`, not by the release
of the wait object at `0x560E66`, so a dump must be taken after the ISR has run through.
`+0x18` is the observable "the publish finished and the next one may start".

---

## 9. First probe

### 9.1 The static probe (run here, no QEMU)

```sh
python3 artifacts/a6700-boot/analysis/cp-dmac/probe.py
# image  artifacts/a6700-boot/cp-fw/cpapp-b.bin  17892024 B
# ... 149 PASS lines (image hash + 148 checks) ...
# 121 instruction, 15 word, 4 string, 5 geometry and 3 slot checks
# all checks passed
```

It re-reads the image and asserts, without capstone or Ghidra: the image hash; 121
instruction byte sequences (every quote in §2-§5); 15 data words (the INTNO entries, the
config tail, the lock-id table); 4 log strings; the four-table geometry of §2.5; and the
62-slot arithmetic of §5 (distinct offsets, `off(61)` ending exactly at the const word).
It is the guard that keeps this document from drifting away from the firmware, and the
first thing to run after any image or address edit.

Deliberately **not** in the probe: any claim about the silicon's timing, the DW bit names,
or the AP-side pages — those are [I]/[A] and belong to their own records.

### 9.2 The first runtime probe (planned, not run)

Once a `cp-dmac` model exists, run observer-free (no gdbstub, no monitor stop, no
stepping; E9211) and dump the words that only the DMAC path can move:

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/analysis/cp-dmac/run-1 \
  --timeout 20 --dump-klog --dump-after 15 \
  --dump-mem 0x016AE0C0:0x180:cp-dmac-status-table \
  --dump-mem 0x011A729C:0x19C:cp-dmac-config \
  --dump-mem 0x011DFA00:0x60:cp-dmac-list \
  --dump-mem 0x03F80000:0x80:cp-ring-page0-low \
  --dump-mem 0x019CA550:0x28:cp-link-flags
```

Falsifiable expectations, in the order that separates the failures:

| Window | Without a DMAC model | With one, after `snd_init_done` |
| --- | --- | --- |
| `0x016AE0C0 + 0x00..0x17F` | all zero (init cleared it; nothing submits) | `+0x00 = 1`, `+0x08` = a timestamp while a list is in flight, back to 0 after the ISR |
| `0x011A729C + 0x18C..0x198` | `{0x193, 0xF6780000, 0xF11C0000, 0xF2C0EB}` | same (a model never writes the config) |
| `0x011A729C + 0x00..0x18` | `+0 = 0`, `+4 = 0x5F`, `+8 = 1` (channel open ran) | same |
| each `S(i)+0x18` | `0` after the open, then a node pointer while in flight | `0` again after each completion |
| `0x011DFA00 + 0x00..0x5F` | zero (no list built while the send gate is shut) | `{1,0x20,src,dst}`, `{1,4,…}`, `{9,4,…}`, `{6,0,0x011DFA00,0}` |
| `0x03F80000 + 0x00..0x7F` | zero | unchanged (the CP never writes its own LOW window) |
| `0x019CA570` | `0` | `1` only after an INTID 290 edge or a `P17.2` sample — **never** written by the model |

The negative control is the run that exists for the current machine:
`cp-pcie-dmac` is plain storage, so a list that is submitted writes the slot words and
then blocks in `0xBD2CFA(0x019CA558)` forever; the observable is `+0x4C` staying 0 and the
send thread never returning. That is the "no model" baseline this contract is measured
against.

---

## 10. Corrections, open issues, assumptions

Corrections to earlier shorthand:

1. **The status table has 8 slots, not 10** (§2.5). Init, ISR and dump all bound at
   `0x180`; the four link tables tile `.bss` without a gap.
2. **The W1C value is per-channel** `(1<<q)|(1<<(16+q))`, not always `0x00010001` (§2.2).
   `0x00010001` is the correct written value only for queue 0.
3. **The CP does not "just write the registers and wait for a bit it never reads".** It
   blocks in `0xBD2CFA(0x019CA558)` and the only signaler is the ISR's callback
   `0xBD227D` (§5.5); the status bit is the *only* path from the device to that wait.
4. **The `+0x200`/`+0x300` blocks are 0x100 bytes each with a 0x200 per-channel stride**,
   in pairs `(0x200+0x200q, 0x300+0x200q)` — not a uniform `+0x200` stride over 0x100
   blocks in the sense of "block base = 0x200 + 0x100*q" (§2.3).
5. **The abort log's `%s` is not a driver name** (§2.2 item 3).
6. **Bank B is not "the second half of a publish"**: the CP publishes only through bank A;
   bank B serves the payload pull (§5.3/§5.4).

Open issues, ordered by what they block:

1. **What the hardware does between issue and status** is [U]; the synchronous execution
   in C13 is a chosen model behaviour. A real engine can retire a list in pieces; the
   guest only observes the final bit, so the model may keep synchronous execution but must
   not claim it is measured.
2. **The inline slot form (`control = 8`)** is decoded from the register writes but has no
   caller in this image; whether `transfer_size`/`sar`/`dar` behave as the DW map says is
   [I].
3. **`0x561048`'s 0x19C channel stride** (§3.1 caveat) is unexercised for `ch = 1`; only
   `(0, 1)` is ever opened. A second channel must not be modelled from that arithmetic
   without a new decode.
4. **The 64-bit operand the receive path packs from bytes at `fp`** (`0x55F73C..0x55F772`)
   is the descriptor's payload address in the AP's contract (E9215 §3.2/§3.4), but the CP
   side does not label it; the byte order of the two halves is [U] (the same unknown
   E9215 lists for the descriptor).
5. **The `0x6_00000000` payload pool** is the AP stub's [A]; nothing in the CP names it
   (§6.4). A CP model must resolve operands, not assume this base.
6. **INTID 403 is still unwired in `sony-a6700-cp.c`** (`:742`, "left unwired"); the model
   needs the GIC line, and the machine has no DMAC, so this contract cannot be exercised
   until both exist.
7. **The ISR's single-clear-per-channel behaviour** (§2.2 item 2) means a model that sets
   both banks in one go will see a second ISR entry. That is guest-visible and should be
   asserted, not "fixed" by clearing both bits from the model.
8. **Index/map registration is not part of this task.** `docs/INDEX.md` (§46, ILCE-6700 CP
   reports) and the `qemu-a6700` area of `tools/research/knowledge_map` do not list this
   document or the DMAC facts yet; the owning session has to add both, and the map build
   (`docs/map/sources/qemu-a6700.toml` + `build`) has to run in the same change.

Assumptions used above and not derivable from the image:

- [A] The peer translation is exactly `0x8_03F8xxxx → 0x4_03F8xxxx` (drop `0x4_00000000`).
- [A] The model executes a list synchronously at the issue write, one list at a time.
- [A] A refused list is reported as `bit 16+q` + INTID 403 (the CP only reads that bit; the
  abort semantics are the DW map's).
- [A] CP DRAM is identity-mapped for DMA operands, so the list VA `0x011DFA00` is also its
  physical address.
- [I] Bank A ↔ status `+0x4C` / clear `+0x58` and bank B ↔ `+0xA0` / `+0xAC` (the CP's own
  code never states the pairing; the AP kernel's DW map does).
- [I] Kind `9` is the last data element and `6` a link-back stop, per the DW `lli`/`llp`
  reading of the same 0x18-byte record.

---

## 11. Files

Added by this work (both new, nothing else edited):

- `docs/a6700-cp/A6700_CP_DMAC.md` — this contract (tracked).
- `artifacts/a6700-boot/analysis/cp-dmac/probe.py` — the static probe of §9.1 (148
  checks) and `disasm.py`, the read-only capstone helper used for the quotes (both
  git-ignored artifacts, like the other `artifacts/a6700-boot/analysis/` notes).

Not edited: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`, `sony-a6700.c`, any test, any
tool under `tools/`, and the sibling contracts (they remain the owners of the AP side, the
frame protocol and the CP link inventory). `docs/INDEX.md` and the knowledge map were left
alone by this task; listing this document under the ILCE-6700 CP reports and adding a
`qemu-a6700` map entry for the DMAC are follow-ups for the owning session (§10, open
issue 8).

Next boundary: a `cp-dmac` device model behind the `0xF6780000` window that satisfies
C1-C16 and the §9.2 dump expectations, followed by the AP endpoint's `WRITE`/`BELL`
pairing against the same run (E9225 §9.1/§9.2).
