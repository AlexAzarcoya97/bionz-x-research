# A6700 CP-side AP-link contract (PCIe DMAC, rings, UIPC ids, peer model)

Date: 2026-11-30. Offline static analysis of `cpapp-b.bin` only. **No QEMU run, no
camera, USB, SD or host `/dev/mem` access was made for this document.** Every runtime
number quoted is a preserved receipt of [E9217](../evidence/9217-a6700-cp-standalone-boot-and-unit-config-boundary.md)
or [E9218](../evidence/9218-a6700-cp-unit-config-stream-and-init1-progress.md) and is
marked with its record. Labels: **[O]** read directly in instruction bytes, data words
or a recorded guest measurement; **[I]** inference from [O] facts; **[A]** assumption (a
chosen value, not derived); **[U]** unknown.

Purpose: define what a CP-side model of the AP link must contain so that the *stock*
`cpapp-b.bin` can receive, answer and publish across the link, and so that the AP
side (`pcie-if.ko`, [E9214](../evidence/9214-a6700-cp-transport-ring-page-and-slot-decode-fixes.md),
[E9215](../evidence/9215-a6700-cp-peer-transport-and-upm-acks.md),
[E9216](../evidence/9216-a6700-cp-reply-chain-first-draw-and-framebuffer-capture.md))
sees the words it already validates. It replaces no record: the AP-side contract stays
in E9214/E9215/E9216, the device windows and the loader in E9217/E9218/E9219, the
stream-link/ADC pages in [A6700_CP_STREAM_LINK.md](A6700_CP_STREAM_LINK.md), and the
init-task/device wait inventory in [A6700_CP_WAIT_MAP.md](A6700_CP_WAIT_MAP.md)
(that map answers "what is the CP waiting on"; this document answers "what must the
peer provide for the *link* to work").

Inputs:

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559`, `ARM:LE:32:v7`, image base `0x00108000`, image end VA `0x12182B8` |
| `artifacts/a6700-boot/cp-fw/tomco.txt` | 741 B, SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `artifacts/a6700-boot/run/fat/Backup.bin` | 2,351,065 B, SHA-256 `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| AP-side module `usr_full/kmod/pcie-if.ko` | SHA-256 `26f376a9025f0b56b5ede7ebabdbf5dd8a5235d6627abe2abfd1430e2af578bc` (E9214/E9215) |
| Machine source read | `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` at this checkout (read only, nothing edited) |

Tools: shared headless Ghidra over plain HTTP on `127.0.0.1:8089`
(`program=/cp/cpapp-b.bin`, read-only: no rename, no re-analyse, no
`disassemble_bytes` on Thumb ranges) and capstone 5.0.7 from
`~/qemu-a6700-build/venv` for every disassembly quoted. Ghidra address = file offset
+ `0x108000` = runtime VA, so Ghidra, these quotes and the guest use the same numbers.
Function *names* in the shared program are auto-generated (`FUN_xxxxxxxx`), so the
names here are behavioural descriptions, not symbols from the image. Instruction
addresses are the address of the first byte of the quoted instruction. The image is
mixed-mode in practice -- the body is Thumb-2 while a few shared helpers are ARM (the
`memset` at `0x612934`, reached with `blx` from Thumb at `0xBD24A6`, is one), so every
quoted range was decoded in the mode its call site uses; decoding an ARM helper as Thumb
produces the nonsense `movs r0,#1; b`-shaped text that can be mistaken for code.

Cross-check tool for byte-level facts: `python -m tools.research.cp_image_index
artifacts/a6700-boot/cp-fw/cpapp-b.bin --base 0x108000 query
strings|xref|mmio|callers ...` (heuristic; Thumb-2 `movw/movt` pairs only, so
`mov.w Rd,#imm` forms are invisible to it — §1.2 is one such case).

---

## 0. Result in one table

| Question | Answer | Evidence |
| --- | --- | --- |
| Where is the CP's PCIe DMAC? | register base `0xF6780000`, taken from the static config struct at `0x11A7428..0x11A7430` | §1.2 [O] |
| Which DMAC registers does the firmware touch? | status `+0x4C` (write/bank A) and `+0xA0` (read/bank B); clear by writing `0x00010001` to `+0x58` / `+0xAC`; a set bit 16 in either is an abort | §1.2 [O] |
| Which interrupt line reports a transfer? | INTID 403, level, core 0, handler `0x560D10` | §1.2 [O] |
| Which lines are the AP doorbells? | INTID 290 (ch 0) and 289 (ch 1), both **edge**, core 0 | §1.3 [O] |
| What does the CP ring back? | GPIO port 18, bit 3 (ch 0) / bit 2 (ch 1), **toggled** (read then invert), once at init for ch 0 | §1.4 [O] |
| What starts pcie-if? | `snd_init_done`, the byte at `0x019CA570`, set by INTID 290 or by `P17.2 == 1` at init | §1.5 [O] |
| Where are the rings? | local `0x03F80000 + ((ch*2+mode) << 17)`, four 128 KiB pages; the AP mirror is the same index at `0x403F80000` | §2.1 [O] |
| Window geometry | window at `page+0x2000`, head `+0x2000`, tail `+0x2004`, 62 slots at `+0x2020`, const/index/flag at `+0x3CE0/+0x3CE4/+0x3CE8` | §2.2–2.3 [O] |
| Descriptor | 32 B `{u64 payload PA, u32 len, u32 dst qid, u32 src qid, u32 status, u64 waiter}` | §2.4 [O]/[I] |
| Contexts | mode 0 `0x016ADE20 + 0x58*ch`, mode 1 `0x016ADED0 + 0x58*ch`; per-channel send contexts `0x016ADF80 + 0xA0*ch`; DMAC table `0x016AE0C0` | §2.5–2.6 [O] |
| Who serves what? | the CP receives on `0x912503D0` and `0x9281074E` (receive loops); it does **not** name `0x9061003C` anywhere | §3.3 [O] |
| Routing rule | a qid with bit 31 is a public id: `0x8xxxxxxx` skips the local public-queue test, `0x9xxxxxxx` runs it; the queue flag/handler test and its error string are decoded | §3.2 [O]/[U] |
| Reply stamping | the reply is stamped with the request's destination id as its own source (message header `-0xC`) | §3.4 [O] |

---

## 1. Registers, windows and interrupt lines

### 1.1 The one config struct the link is built from [O]

All four link constants live in one static configuration struct at `0x11A729C`, read as
`[0x11A729C + offset]` (base register loaded at `0x561334`: `movw r8,#0x729c;
movt r8,#0x11a`):

| Word | Value | Read by | Meaning |
| --- | --- | --- | --- |
| `[0x11A7428]` (`+0x18C`) | `0x00000193` | `0x5613BE`: `ldr.w r0,[r8,#0x18c]` then `blx 0x5D8C0C` | INTID 403, passed to `ena_int` |
| `[0x11A742C]` (`+0x190`) | `0xF6780000` | `0x560D22`, `0x561354`, `0x560D6C`, `0x560D7A` | PCIe DMAC register base |
| `[0x11A7430]` (`+0x194`) | `0xF11C0000` | `[0x11A7430]` only (data) | PCIe PHY base pointer |
| `[0x11A7434]` | `0x00F2C0EB` | — | points into the rodata name table (`Genlock…` family), not a device address |

Both device addresses exist **only as data words**: a `movw/movt` or literal-pool scan of
the whole image finds no code that builds `0xF6780000` or `0xF11C0000`
(`cp_image_index query xref 0xF6780000` -> 0 refs). A simulator must take them from the
struct, and must not expect the firmware to touch the PHY: there is no PHY register
access anywhere on the observed init path [O for "no reference"; U for what the real
silicon does].

### 1.2 `0xF6780000`: the DMAC register subset the firmware uses [O]

`0x561320` (`pcidma` init, user-init routine 2 per E9217 §1):

- `0x56132C..0x561350` clears the descriptor table at `0x016AE0C0` (four dwords) and
  stores the timeout `0x000F4240` at `+0x10`.
- `0x561354: ldr.w r3,[r8,#0x190]` loads `0xF6780000`; a zero base takes the error exit
  at `0x561432`.
- `0x56135C: movs r1,#0x5f`; `0x56135E: add.w r2,r3,#0x300`;
  `0x561362: add.w sl,r3,#0x200` -- **the per-channel blocks start at `+0x200` and
  `+0x300`**; the loop at `0x56137E..0x5613BC` builds eight 0x30-byte descriptors that
  point at `+0x200+q*…` and `+0x300+q*…` (r2 advances by `0x200` per iteration).
- `0x5613C2: blx 0x5D8C0C` = `ena_int(403)`; on failure it prints
  `(PCIEDMAC_ERR)%s: enable_irq %u failed: %d` and traps (`0x5613C8..`).

`0x560D10` (the INTID 403 handler):

| Address | Instruction | Effect |
| --- | --- | --- |
| `0x560D22` | `ldr.w r0,[r6,#0x190]` | DMAC base |
| `0x560D26` | `ldr r1,[r0,#0x4c]` | write-channel (bank A) interrupt status |
| `0x560D28` | `ldr.w r2,[r0,#0xa0]` | read-channel (bank B) interrupt status |
| `0x560D2C` | `orrs.w r0,r2,r1`; `0x560D34: bne` | both zero -> "spurious" log path (`adr r0,#0x1c0`, `0xBD2EB4`) |
| `0x560D54` | `ands.w r0,r0,#0x10001` | only bits 0 and 16 are handled |
| `0x560D60` | `tst.w sl,r1` (`sl = 0x10001`) | picks the clear register |
| `0x560D64..0x560D74` | `mov r1,#0x58` / `it eq; moveq r1,#0xac`; `str.w sl,[r2,r1]` | **writes `0x00010001` to `+0x58` (write clear) or `+0xAC` (read clear) — write-1-to-clear of both halves** |
| `0x560D70..0x560D86` | `cmp.w r0,#0x10000; blo`; else `adr r0,#0x1a4` (`DMA#%d:abort`) and `return -1` | a bit in the **upper** half (0x10000) is an abort, not a completion |

So the minimal DMAC register file is: `+0x4C`, `+0x58`, `+0xA0`, `+0xAC`, plus the
channel blocks that start at `+0x200` and `+0x300` (the descriptor loop walks them with
a `0x200` step and a `-0x100` offset, `0x561386`/`0x5613B6`). An access to any other
register is unproven; the per-channel semantic of the blocks is [U] beyond "the eight
descriptor records written at init point there".

**W1C is load-bearing**: storing the clear value would make the handler see a
permanently non-zero status and re-enter on every enable, exactly the AP-side failure
E9214 §3.1 measured for `+0x104` on the root complex. Note the current machine state:
`sony-a6700-cp.c` maps `0xF6780000` (4 KiB) and `0xF11C0000` (256 KiB) as plain storage
(the line numbers shift; see the `cp-pcie-dmac`/`cp-pcie-phy` calls), i.e. today a
write to `+0x58` would be read back verbatim. A DMAC model therefore has to *replace*
the window's behaviour, not add a window.

### 1.3 INTID 290 / 289: the AP doorbells [O]

The static INTNO table at `0xE8B664` (count `[0xE917F0] = 0xC2` = 194 entries × 7
words, entry = `{intno, 0, handler|1, attr, prio, pid, affinity}`) holds:

| Entry address | intno | handler | attr | pid / mask | Name string | Body |
| --- | --- | --- | --- | --- | --- | --- |
| `0xE8C250` | `0x122` = **290** | `0xBD2331` -> Thumb `0xBD2330` | `2` = **edge** | `1` / `1` = core 0 | `pcie_rc_int_lo` (`0x55F3C8`) | `bl 0x560654` (snd_init_done), `bl 0xBD27D2(0)`, tail `b 0x5606AC(0)` |
| `0xE8C26C` | `0x121` = **289** | `0xBD2349` -> `0xBD2348` | `2` = **edge** | `1` / `1` | `pcie_rc_int_hi` (`0x55F3D8`) | `bl 0xBD27D2(1)`, tail `b 0x5606AC(1)` |
| `0xE8C288` | `0x193` = **403** | `0x560D11` -> `0x560D10` | `0` = **level** | `1` / `1` | (no string) | §1.2 |

(The addresses above are the `intno` word of each record; `[A6700_CP_WAIT_MAP.md](A6700_CP_WAIT_MAP.md)`
§6 quotes `0xE8C244` / `0xE8C260` / `0xE8C288` for the same three records — those are
0x0C before the `intno` word for the first two, so anchor any cross-check on the `intno`
word at `0xE8C250` / `0xE8C26C`.)

The names are passed to the attach helper in `0x55F360`: `0x55F36A: mov.w r0,#0x122`,
`0x55F372: bl 0xBD2E1C` (clear pending), then a 6-word descriptor
`{0x122, 0xBD2331, "pcie_rc_int_lo", 0, 0, 0}` on the stack at `sp+0x00..sp+0x14`
(`0x55F376..0x55F390`) and `bl 0xBD2E16`; the same block follows for `0x121` /
`0xBD2349` / `"pcie_rc_int_hi"` (`0x55F396..0x55F3BA`). Both are enabled there, in that
order, ch 0 first.

`0xBD27D2(ch)` selects the mode-0 ring context and runs the receive sequence:
`movw r0,#0xde20; movs r5,#0x58; movt r0,#0x16a; mla r0,r4,r5,r0; bl 0x55F42C`
(`0xBD27D8..0xBD27E8`). The mode-1 variant is `0xBD27A6` (`movw r1,#0xded0`).

**Consequence for a peer model:** 289 and 290 are *edge* lines. The model must deliver a
one-shot rising edge per doorbell pulse; a held level would either be missed (edge) or
re-enter (level) depending on how the model drives the GIC. Which device or GPIO pin
asserts them is **not** in this image: no code writes them and no GPIO interrupt-status
register is read [O for the absence of writers]. **Do not invent a pin->INTID wire**
(see §7).

### 1.4 GPIO: the ready input and the ring-back outputs [O]

Block: base `0xF101D000`, port `n` at `+n*0x1000`, ports `0..0x14` (the range check is
`cmp r5,#0x14; bhi` at `0xBDB0A2`). Port 17 = `0xF102E000`, port 18 = `0xF102F000`.

| Accessor | Register | Code |
| --- | --- | --- |
| `0xBDABCE(port,bit)` -> bit of `+0x00` | direction (1 = output) | `movw r2,#0xd000; lsls r0,r0,#0xc; movt r2,#0xf101; ldr r0,[r2,r0]; lsrs r0,r1; and r0,#1` |
| `0xBDAC26(port,bit)` -> bit of `+0x10` | pad / input data | `movw r2,#0xd010` … `ldr r0,[r2,r0]` |
| `0xBDAC40(port,bit)` -> bit of `+0x40` | output latch | `movw r2,#0xd040` … `ldr r0,[r2,r0]` |
| `0xBDABE2(port,bit,level)` | `+0x44` = set, `+0x48` = clear | `orr r3,r0,#0x48; it ne; orrne r3,r0,#0x44; str 1<<bit,[r3]` |
| `0xBDB09A(port,bit)` | **read** = input ? pad : latch | `bl 0xBDABCE`; if 0 `b 0xBDAC26`, else `b 0xBDAC40` |
| `0xBDB08E` / `0xBDB082` | clear / set | `movs r2,#0; b 0xBDABE2` / `movs r2,#1; b 0xBDABE2` |

**Ring-back (CP -> AP doorbell).** Table `0xE7CC98`: `{0x00000312, 0x019CA568}`,
`{0x00000212, 0x019CA56C}` -- i.e. byte 0 = port `0x12` (18), byte 1 = pin `3` (ch 0) or
`2` (ch 1), and the following word is the shadow address. `0xBD2380(ch)` clamps
`ch <= 1`, loads the entry, reads the line with `0xBDB09A`, and then **inverts** it:
`cbz r0` -> set, else clear (`0xBD23B8..0xBD23C8`). It is a toggle, not a pulse-width
driver, and the shadow byte is what makes the next call invert again.

**Ready input (AP -> CP).** `0x55E8F0: movs r0,#0x11; 0x55E8F2: movs r1,#2;
0x55E8F4: bl 0xBDB09A` reads port 17 bit 2; if it returns 1 the init calls
`0x560654` (§1.5). The pin is only *sampled at init*; nothing polls it later. Which AP
pin drives CP `P17.2` is [U] -- the AP side reads its own `P17.4`/`P17.3`
(`pcieif-ring-protocol.md` 3) and no code on either side declares the wire.

**Init sequence of the two doorbell shadows.** `0xBD235C` stores `1` at `0x019CA568`
(`0xBD2360..0xBD236A`, via `0xBD2E46`) and `2` at `0x019CA56C` (`0xBD236E..0xBD237C`).
The values are levels, not counts [U why 1 and 2].

### 1.5 `snd_init_done` = the byte at `0x019CA570` [O]

`0x560654` is the setter:

```
0x560654  movw r0,#0xa570 ; 0x560658 movt r0,#0x19c
0x56065C  ldrb r1,[r0]    ; already set?
0x56065E  cbz  r1,#0x560662
0x560660  bx   lr         ; yes -> return (one-shot)
0x560662  push {r4,r6,r7,lr}
0x560666  movw r4,#0xdf80 ; 0x56066C movt r4,#0x16a   ; 0x016ADF80
0x56066A  movs r1,#1                                  ; the value written below
0x560670  strb r1,[r0]                                ; flag = 1
0x560674  bl   0xBD2D58   ; 0xBD2D58(0x016ADF80+4)  -- release/signal [I]
0x56067C  bl   0xBD2D58   ; 0xBD2D58(0x016ADF80+0xA4) -- release/signal [I]
0x560682..0x560686        ; log "PCIeIF Trigger from other chip" (0x56068C)
```

Call sites: `0xBD2334` (INTID 290 handler) and `0x55E8FC` (P17.2 == 1 during pcie-if
init). There is exactly one **clearer**, `0xBD295C`
(`movw r0,#0xa570; movs r1,#0; movt r0,#0x19c; strb r1,[r0]`), reached only from the
pcie-if shutdown routine `0xBD1CCC` (`0xBD1CD8: bl 0xBD295C`, followed by
`dis_int(0x122)` and `dis_int(0x121)` at `0xBD1CDC..0xBD1CE8` and the context reset
`0x5600D8`); no caller of `0xBD1CCC` was found, so the teardown trigger is [U].
`cp_image_index query xref 0x019CA570` gives exactly `0x560184`, `0x560562`,
`0x560654`, `0xBD295C` — two reads in the send thread, the setter, the clearer.

The send thread `0x56016C` gates on it (`0x5601D8: ldrb r0,[0x19CA570];
0x5601DA..0x5601DE: cmp r0,#1; bne 0x5601CE` where `0x5601CE` sleeps via
`0xBD2CFA`). Two tasks run it: the dispatcher `0xBD2472` maps task `0xC4` -> `0x56016C(0)`
and task `0xC9` -> `0x56016C(1)` (`0xBD247A..0xBD2496`).

The next two words of the same area are part of the structure: an 8-byte dump
`0x019CA570` reads `00000000 016ADF80` in five independent runs (E9221 §5 [O]), i.e.
`0x019CA574 = 0x016ADF80` (the per-channel send-context base of §2.6). No writer of that
word was found [U]; a model must not write it either.

Consequence: **without a peer the CP's send threads never leave the gate**, because
neither the INTID 290 edge nor the `P17.2` sample happens. That is the correct
fail-closed baseline (§6).

### 1.6 pcie-if init order (`0x55E8B0`) [O]

```
0x55E8BA bl 0xBD217A            ; 0xBD2CAA(0x019CA558), 0x019CA564 = 0
0x55E8BE bl 0xBD23DA            ; ring contexts + ten act_tsk (§2.5, §4)
0x55E8C2/CA movw r0,#0x724c; movt r0,#0x11a; blx 0x5F39E4   ; reg_public(0x11A724C)
0x55E8CE bl 0xBD235C            ; doorbell shadow init (§1.4)
0x55E8D2/0x55E8D4 bl 0x55F360   ; attach + enable 290/289 (§1.3)
0x55E8D8/DC movs r0,#0; movs r1,#1; bl 0x561048   ; DMAC channel open (0,1)
0x55E8E0 bl 0xBD1CF4            ; 0xBCF800(0x11A726C)
0x55E8E4/0x55E8E6 log "PCIeIF Trigger to other chip" (0x55E904)
0x55E8EA movs r0,#0; bl 0xBD2380        ; one P18.3 toggle (ch 0)
0x55E8F0..0x55E8FC P17.2 sample -> snd_init_done if 1
```

`0x11A724C` = `{0x00FBD6C3 "pcieif", 0x0055E86D public callback, 0x00FBD6CA …
"pcieif command"}`. `0x55E86C` dispatches on `cmd == 2`, compares the first word of the
message with the literal `"dump"` at `0x55E8A8` (`0x55E888` `cmp r5,#4` / `0x55E88A`
`cmpeq r0,#0`), and otherwise tail-calls `0x55F1C0` (the command handler). Only the
registration shape is load-bearing for the peer model; the command bodies are [U].

---

## 2. Ring pages, geometry and contexts

### 2.1 Page address [O]

`0xBD2706(ctx, ch, mode)` builds the page (caller `0xBD26C8` loops `ch = 0..1` twice,
once per mode, `0xBD26E2..0xBD26FE`):

```
0xBD2710  add.w r5, r2, r1, lsl #1     ; r5 = mode + 2*ch          (index 0..3)
0xBD2718  mov.w r6, #0x3f80000         ; page base
0xBD272E  add.w r6, r6, r5, lsl #17    ; page = 0x03F80000 + idx<<17
```

Four pages of 128 KiB: `0x03F80000`, `0x03FA0000`, `0x03FC0000`, `0x03FE0000`
(`0x03F80000..0x03FFFFFF`), all inside `cp.dram` [O for the constants; the mapping is
the machine's `cp_ram[0] = [0, 0x10000000)`, `sony-a6700-cp.c`].

The AP mirror is the same index at PA `0x403F80000` (E9215 §3.3: `(0x201FC + 2*ch +
mode) << 17`; `0x201FC << 17 == 0x403F80000`). The difference is exactly
`0x4_00000000` (bit 34 -> bit 35), which is why every peer word below carries the high
word `8`.

`0xBD2706` stores the peer addresses as **two-word pairs**:

```
0xBD2724/0xBD2760  ctx+0x10/+0x14 = 0x8_03F80020 + idx<<17   (peer LOW-window slot 0)
0xBD2744/0xBD2750  ctx+0x18/+0x1C = 0x8_03F80004 + idx<<17   (peer LOW-window tail)
0xBD274C/0xBD275C  ctx+0x20/+0x24 = 0x8_03F81CE8 + idx<<17   (peer LOW-window flag)
0xBD2760           ctx+0x28       = 0x03F80000 + idx<<17     (local page, 32-bit)
```

### 2.2 The window is at `+0x2000` [O]

`0xBD276C: movw r0,#0x3ce0` … `0xBD2770: orr r1,r6,#0x2000; 0xBD2774: str.w r8(=1),[r6,r0]`
sets the const, and `0xBD2778..0xBD277C` passes `window = page|0x2000` to `0xBD2498`,
which stores it at `ctx+0x30` and **clears the 0x1CE0 bytes at `window`**
(`0xBD249E: str r1,[r0,#4]; 0xBD24A2: mov.w r1,#0x1ce0; 0xBD24A6: blx 0x612934` = the
ARM `memset(dst, 0, len)` at `0x612934`: `mov r2,r1; mov r1,#0; b …`).

Window layout (identical on both sides, E9214 §3.5, E9215 §3.1):

| Offset from window `W = page + 0x2000` | Word | Producer | Consumer |
| --- | --- | --- | --- |
| `W+0x0000` | head = **consumer** index, 0..61, mod 62 | page owner | — |
| `W+0x0004` | tail = **producer** index | peer | — |
| `W+0x0020 .. W+0x1CDF` | 62 slots | peer writes `slot(i)` | page owner reads `slot(head)` |
| `W+0x1CE0` | const `1` (the "flag = 1" DMA source) | page owner | peer copies it into its flag word |
| `W+0x1CE4` | the page owner's index for this window (receive index) | page owner | peer reads it |
| `W+0x1CE8` | flag written by the peer (1 = data available) | peer | page owner |

Slot arithmetic, counted from `W` exactly as E9214 §3.5 defines it
(`n = i + 1`, `i = 0..61`):

```
slot(i) = W + 0x20 * ((((n) & 7) - 1) + (n >> 3)*32 + 1)
        -> slot(0) = W+0x020, slot(7) = W+0x400, slot(61) = W+0x1CC0
```

counted from the first slot (`B = W+0x20`) the CP's own code uses

```
off(i) = 0x20 * (((n & 7) - 1) + (n >> 3)*32)      ->  off(0) = 0, slot(i) = B + off(i)
```

Verified identically in three places: the CP send path `0x560344..0x560360`
(`and.w r3,r3,r2,lsl#2` with `r3 = 0x1e0`, `mvn r3,#0x1f`, `add.w r2,r3,r2,lsl#5`),
the CP ack path `0x55FB44..0x55FB58`, and the AP's `queue_get_direct` (E9214 §3.5).

Index wrap: both paths read the index as **four bytes** and rewrite it as four bytes
(`0x5602BC..0x560320` for the send index at `page+0x1CE4`; `0x55FAFE..0x55F5B6` and
`0x55FB30` for the receive index at `page+0x3CE4`), computing `(i+1) mod 62` with the
`0x84210843` reciprocal multiply. The send loop stops at **61 outstanding**
(`0x56047C: ldr r0,[r4]; 0x56047E: add.w fp,fp,#1; 0x560482: cmp r0,#0x3d;
0x560484: blo.w 0x5602A4`) — the same bound the AP enforces, so a peer model that
never acks deadlocks both ends after 61 requests (E9215 §1.4).

### 2.3 The two control triples [O]

| Triple | Addresses | Set by | Meaning |
| --- | --- | --- | --- |
| HIGH (`window + 0x1CE0`) | page `+0x3CE0 / +0x3CE4 / +0x3CE8` | `0xBD2764..0xBD279C` | inbound-message ring: const = 1, receive index = 0, flag |
| LOW (`window + 0`) | page `+0x1CE0 / +0x1CE4 / +0x1CE8` | `0xBD28F6..0xBD28FE` | outbound-message/ack scratch: const = 1, send index = 0, flag written by the peer |

The init writes are literal: `0xBD276A: str r1(=0),[r6,0x3ce4]`,
`0xBD2774: str.w r8(=1),[r6,0x3ce0]`, and in the per-channel send context
`0xBD28F6: str.w r8(=0),[r1,0x1ce4]`, `0xBD28FE: str r2(=1),[r1,0x1ce0]`.

The nine words are **not** interchangeable: the peering rules in §5.4 depend on which
triple a write targets.

### 2.4 Descriptor: 32 bytes [O for size, I for fields]

Both directions move a 32-byte record per slot: the send list uses `movs r2,#0x20`
(`0x56036A`) and the ack/receive list reuses `0x20` (`0x55FB6E`). Field offsets come
from the AP writer/readers (E9215 §3.2, writer `pcie-if.ko` `.text` `0x34e8`,
consumers `0xca8/0xcac/0xd48/0xdf8`):

| off | field | little endian |
| --- | --- | --- |
| `0x00` | payload physical address (64) | `u64` |
| `0x08` | payload length | `u32` |
| `0x0C` | destination qid | `u32` |
| `0x10` | source qid | `u32` (`0xA5A5A5A5` when the sender never set one) |
| `0x14` | status (1 = request; ack overwrites it) | `u32` |
| `0x18` | waiter handle (sync only, 0 for async) | `u64` |

The CP decodes the same record at `slot(head)` field-by-field with byte loads
(`0x55F5B8..0x55F600`, then delivers it with `bl 0x559190` at `0x55F606`). The
byte-order of the two 64-bit halves and the exact CP-side use of `0x18` are [U]; a peer
model should treat the record as opaque except for what it must write (E9215 §3.2 is the
authority, since the AP validates it).

### 2.5 Per-`(mode, ch)` contexts `0x016ADE20` / `0x016ADED0` [O]

`0xBD2620` (and the twin `0xBD265C`) select the table:

```
0xBD2628  movw r3,#0xded0 ; 0xBD2632 movt r3,#0x16a   ; mode != 0
0xBD262E  movw r2,#0xde20 ; 0xBD2636 movt r2,#0x16a   ; mode == 0
0xBD2636  cmp r1,#0    ; 0xBD263C it eq ; 0xBD263E moveq r3,r2
0xBD2640  movs r1,#0x58 ; 0xBD2642 mla r0,r0,r1,r3    ; ctx = table + 0x58*ch
```

So **mode 0 (async) lives at `0x016ADE20 + 0x58*ch`**, **mode 1 (sync) at
`0x016ADED0 + 0x58*ch`**, `ch = 0..1`, `0x58`-byte entries. `0x016ADED0` is
`0x016ADE20 + 2*0x58`, i.e. the second table starts exactly two entries later.

Field map (all from `0xBD2706`, all `.bss` so zero before init):

| Offset | Content | Instruction |
| --- | --- | --- |
| `+0x00` | `mode + 2*ch` (page index) | `0xBD2720` |
| `+0x04` | `ch` | `0xBD2720` |
| `+0x08` | `mode` | `0xBD2728` |
| `+0x10`/`+0x14` | peer LOW slot-0 address (64) | `0xBD2750` |
| `+0x18`/`+0x1C` | peer LOW tail address (64) | `0xBD275C` |
| `+0x20`/`+0x24` | peer LOW flag address (64: lo = `page+0x1CE8`, hi = 8) | `0xBD275C`, `0xBD2760` |
| `+0x28` | local page (32-bit) | `0xBD2760` |
| `+0x2C` | queue object; `+0x30` = window base | `0xBD2778`, `0xBD249E` |
| `+0x34`, `+0x40` | queue objects (`0xBD2CAA`) | `0xBD2784`, `0xBD278C` |
| `+0x4C` | ready flag = `1` (threads wait for it) | `0xBD279C` |
| `+0x50` | local flag address `page + 0x3CE8` | `0xBD279C` |

### 2.6 Two more tables a model may see [O]

- **Per-channel send contexts** `0x016ADF80 + 0xA0*ch` (ch 0, 1; five sub-blocks at
  `0x48` stride: `0x56025E: add.w r0,r5,r5,lsl#3; 0x560262: add.w r0,sl,r0,lsl#3`).
  `0xBD2822` initialises them and is where the peer **HIGH-window** addresses are
  built: `0xBD28A4: movw r1,#0x2004` / `0xBD28AE: movt r1,#0x3f8` (tail),
  `0xBD28C2: adds.w r4,r2,#0x1c` (slot 0 = `page+0x2020`), `0xBD28B6/0xBD28CE`
  (`page+0x3CE8` flag), each with the high word `8` (`0xBD28BA..0xBD28DE`).
- **DMAC descriptor table** `0x016AE0C0`: four dwords cleared and a `0xF4240`
  timeout at `+0x10` by `0x56132C..0x561350`; the ISR walks it
  (`0x560D3E: movw r4,#0xe0c0; 0x560D50: movt r4,#0x16a`).

---

## 3. Message ids, directions, stamping and routing

### 3.1 The message header and the source stamp [O]

`0xBCFBC4(msg, qid)` is `str r1,[r0,#-0xc]`; `0xBCFBCA(msg)` is `ldr r0,[r0,#-0xc]`.
The OSAL message header therefore carries the source qid **0x0C bytes before the
payload pointer the API takes**, and the AP's `*(msg-0x40) = arch_va_to_phys(msg)`
(E9215 §3.2) is the same header block, further down. A transport that fills
descriptor offset `0x10` (src qid) from this header reproduces both sides' observable
behaviour [I from the two layouts].

### 3.2 The routing rule [O]

`0x5595D0(qid, buf, len, 0)` is the common send core. Before it allocates:

```
0x5595DC  bfc  r0,#0xf,#0x11          ; lookup key = qid with bits 15..30 cleared
0x5595E6  bl   0xBCF53A               ; find the queue object into fp
0x5595FE  and  r0,r5,#0x70000000      ; bits 28..30
0x559604  cmp  r5,#0 ; it lt ; movlt r2,#1        ; r2 = bit 31
0x55960A  cmp.w r0,#0x10000000 ; it ne ; movne r3,#1
0x559616  tst  r2,r3 ; bne 0x55962A   ; bit31 set AND bits28..30 != 1 -> skip the public-queue test
0x55961A  ands r2,r0,#8 ; beq 0x55962A            ; queue flag bit 3 clear -> allocate path
0x559620  ldr.w r2,[fp,#0x18] ; cmp #0 ; beq 0x55972E
```

`0x558AC4` (the pre-built-message send) has the same test at `0x558AFA..0x558B02`
(`and r0,r4,#0x70000000; cmp.w r0,#0x10000000; beq`).

Reading, with the `0x9xxxxxxx` ids of this link in mind (`0x9` = bits 28..30 == `001`):

| qid form | What the send core does |
| --- | --- |
| bit 31 clear | queue lookup by `qid & 0x7fff`; then the public-queue test below |
| `0x8xxxxxxx` (bit 31, bits 28..30 = `000`) | **skips the public-queue test** and always goes to the allocate path |
| `0x9xxxxxxx` (bit 31, bits 28..30 == `001`) | treated like a local id: the public-queue test runs |

The test itself: a queue object whose flag word has bit 3 set **and** whose handler
pointer at `+0x18` is null hits `0x55972E`, which logs
`**UIPC ERROR** %s: alloc_msg() for unfetched dynamic queue QID[%x]` (format at
`0xFBC51D`, `0x55972E..0x55973C`); every other combination is allocated and inserted
into the queue (`0x55962A..0x55967E` -> `0x55A304`). The registered public callback is
where the AP's `osal_uipc` delivers a public id (`E9212` §5 [O]: "a public id is passed
to the registered public callback and is never linked into the queue at `q+0x10`"); the
CP-side invocation of that callback is **not decoded here** [U]. For the peer model the
consequence is narrow and safe: an "`0x8` / `0x9`" id is a *public* id that the
transport, not a local queue, decides about -- never a plain local queue number.

`0x559190(qid, buf, len)` (a copy-then-send wrapper, `0x5591B4..0x5591C8` ->
`0x5595D0`) adds the argument checks: `(qid & 0x7fff) != 0` and bit 15 clear
(`0x5591B4: movw r0,#0x7fff; 0x5591B8: tst r4,r0; beq` and `0x5591BC: lsls r0,r4,#0x10;
0x5591BE: bmi` -> error) and `len <= 0x1000` (`0x5591AE: cmp.w sb,#0x1000; bhi`).

Consequence for a CP peer model: the transport, not the id, decides delivery. The CP
delivers a received request with an ordinary `osal_snd_msg`-shaped send to the
descriptor's destination qid (§2.4); an id with no live consumer fails in the CP's own
send core and is dropped [I from the decode]. The one id in this family that the CP
does **not** name at all is `0x9061003C` (§3.3).

### 3.3 Reference census: what the CP actually names [O]

`cp_image_index query xref` plus a raw `movw/movt` pair scan
(`0x9xxxxxxx` immediates, 1,503 pairs). "receive" = the site calls `0x559334(qid, …)`
(the blocking receive; `0x559334` is reached from the `0x1A35D8` wrapper at `0x1A3612`),
"send" = it calls `0x559190` / `0x558AC4` / `0x506B1C`.

| qid | AP direction (E9215/E9216) | CP sites | CP role |
| --- | --- | --- | --- |
| `0x912503D0` | updater cmd-4 request, reply-wait | `0x400AA4`, `0x400BB0` | **server**: receive loop at `0x400AC2` (`mov r2,#-1`), reply builder `0x400BB0`; its own strings name it `LIF: Mount_tsk_ReceiveUipcAsyncMsg` (`0x400B04`) with `LIF: Unknown source SID:%x` (`0x400B38`) |
| `0x9281074E` | av-cam OSD transfer `cmd 0x2001`, reply-wait | `0x165528`, `0x56D6FC`, `0x56D7D0`, `0xBD893A` | **server** (receive loop `0xBD893A` -> `0x1A35D8` with timeout `-1`) plus own senders |
| `0x92840747` | ADF `adf_set_hdmi_format` `0x032f` | 265 | command dispatch (`0x1B15D0: cmp r2,#0x23; tbb [pc,r2]`) i.e. an ADF handler family |
| `0x909A015A` | `hdmi_set_premium_photo` `0x0102` | 32 | sender (`0x225C7A` -> helper `0x225CC0`) |
| `0x90280964` | OptionInstall time-manager A/B | 2 | sender (`0xBFD740: bl 0x559190`) |
| `0x9004015E` | `mpr::capidtbl` cap-id command | 3 | **both**: receive `0x44C5C8` (`bl 0x559334`), send `0xAC47E0` (`bl 0x558AC4`) |
| `0x92850750` | cap-id table transfer | 1 (`0x581510`) | sender via helper `0xBDFB16` |
| `0x9092083F` | upm notify (AP: 12 samples) | 1 (`0x58AA52`) | **server**: `bl 0x559334` |
| `0x92A208FC` | upm notify, len 96 | 1 (`0xBF027C`) | sender (`0x558AC4`) |
| `0x928708F7` | upm notify, len 16 | 1 (`0xBFDACE`) | sender, payload `{0x0092015A, …}` |
| `0x9061003C` | DMM pool-1 alloc (E9215 §3.8) | **0** | **absent from `cpapp-b.bin`** (the only `0x9061xxxx` immediate is `0x90610823`) |

Two corrections that follow:

1. **`0x9061003C` is not a decoded CP receiver.** Everything E9215 §3.8 says about the
   reply is the *AP's* validation; the CP firmware in this tree never names the id. A
   peer model may answer it (as `cp-dmm-reply` does), but that answer is [A] relative
   to `cpapp-b.bin` and must stay exact-match and fail-closed. The CP's own DMM module
   uses a different public id, most plausibly `0x90610823` [U].
2. **The CP sends upm-family notifications too** (`0x92A208FC`, `0x928708F7`), so "upm
   notifications" are bidirectional; a model that only acked AP->CP upm traffic would
   leave the CP's own sends unanswered (the CP does not appear to wait for them [U]).

### 3.4 Reply stamping [O]

`0x400BB0` is the `0x912503D0` server's sender (`0x400AA4` receives, `0x400BB0` answers):

```
0x400BC2  bl   0x506B1C        ; build the answer (0x506B1C sends via 0x559190)
0x400BD0  ldr  r0,[sp,#4]      ; message
0x400BD2  movw r1,#0x3d0 ; 0x400BD6 movt r1,#0x9125
0x400BDA  bl   0xBCFBC4        ; set_msg_src(msg, 0x912503D0)
0x400BE0..0x400BE4            ; blx 0x612240 = memcpy(body of arg1, len arg2)
0x400BEA/0x400BEC             ; bl 0x558AC4(reply_qid = arg0, msg)
```

The caller passes the dynamic reply qid in `r0` and the body in `r1`/`r2`; the message
it sends is stamped with `0x912503D0` as its **source**. So a CP reply carries the
request's destination id as its own source qid, while the destination is the dynamic
reply qid the request supplied. The AP side then frees the message on the send-ack
(E9215 §3.6) and matches the reply by qid, not by source.

### 3.5 What the CP logs and what it refuses

The link code logs through `0x5F9874` / `0x5F8BE8` / `0x5F6DEC` with the `PCIeIF:%s,%d,
%d,%x,%x,%d` format (`0x55EF48`, `0x55FFA4`, `0x560BF0`) and the two direction strings
`PCIeIF Trigger to other chip` (`0x55E904`) and `PCIeIF Trigger from other chip`
(`0x56068C`). Those two lines are the cleanest observer-free markers for "the CP
published" and "the CP was started by the peer".

---

## 4. What the CP waits for (startup dependency chain)

In order, each item is a thing a peer model must satisfy for the stock firmware to
leave its gates:

1. **The user-init gate** (E9217 §1): with `tomco.txt` at `0x00100000` and
   `usrrtn_cfggrp = 2`, all 14 routines run, including `PCIEIF_INIT` (`0x55E8B1`) and
   `PCIDMA_INIT` (`0x561321`). [O measured, E9217]
2. **Ten pcie-if tasks.** `0xBD23DA` activates task ids `0xC2`..`0xCB` — exactly ten
   `act_tsk` calls through `0x5E2A60` (last one via the veneer `0xC12C30`) — right after
   `0xBD26C8` builds the four ring contexts [O]. The ten names sit at
   `0xFD01C5..0xFD0249` in the task-name array `0xE9141C..0xE91440`:
   `PCIEIF_SYNC_RCV`, `PCIEIF_ASYNC_RCV`, `PCIEIF_SND`, `PCIEIF_E_ASY`,
   `PCIEIF_E_SYN`, `PCIEIF_RCV_S_RT`, `PCIEIF_RCV_A_RT`, `PCIEIF_SND_RT`,
   `PCIEIF_E_ASY_RT`, `PCIEIF_E_SYN_RT` [O].
3. **`snd_init_done`** must become 1 (§1.5): INTID 290 edge, or `P17.2 == 1` at init.
   The two send threads (`0xC4`, `0xC9`) block until then.
4. **The receive contexts' ready flag** `ctx+0x4C == 1` and window base `ctx+0x30`
   non-zero: set by `0xBD2706` during `0xBD23DA`, so the receive threads
   (`0x55F42C`, wait at `0x55F496..0x55F4B2`) start once the tasks are activated [O].
5. **A DMAC completion** for a publish/ack list: the status bit in `+0x4C`/`+0xA0`
   and INTID 403 (§1.2). Whether any thread *sleeps* on it, or the senders simply
   re-read their queues, is [U]; the ISR is the only completion handler [O].
6. **Edge doorbells** for the AP's pulls: 289/290 are edge (§1.3), so each AP doorbell
   must be a distinct edge; a level that stays high is not a second event.
7. **One CP ring-back at init**: `0x55E8EA` toggles P18.3 once (§1.4) so the AP sees a
   transition after the CP registered its handlers.

The CP does **not** wait for link training, PHY firmware or BAR/iATU programming: no
such access exists in the image (§1.1) [O for the absence].

---

## 5. Minimal peer model (normative)

The model must be a *peer*, not a shim inside the CP: everything below is expressed as
device behaviour the guest's own code then consumes.

### 5.1 GPIO

- Model ports `0..0x14` at `0xF101D000 + port*0x1000` with `+0x00` direction, `+0x10`
  pad, `+0x40` latch, `+0x44` set, `+0x48` clear (§1.4). Bit 0 of a set/clear write is
  the only shape the firmware uses; any other bit pattern may be refused visibly.
- **Inputs:** `P17.2` is a model input with an explicit reset level (default 0, i.e.
  "peer not ready"). Its value is only sampled by `0x55E8F4` at init.
- **Outputs:** `P18.3` (ch 0) and `P18.2` (ch 1) are guest-written latch bits. The
  model must expose the *transitions* (read `+0x40` before and after a `+0x44`/`+0x48`
  write, or snoop the write) because the doorbell is a toggle, not a pulse. A model that
  only reports "the guest wrote set" loses the second bell.
- Do **not** connect `P17.2` to `P18.3`/`P18.2` internally, and do not derive the
  INTID 289/290 lines from any pin (§7).

### 5.2 INTID 289 / 290

- Two edge input lines to the CP GIC, ch 0 = 290, ch 1 = 289, core 0.
- Provide an explicit, logged "raise 290" / "raise 289" action, callable at a defined
  guest time (the AP's doorbell, E9215 §3.7: "doorbell P17.4"). Nothing else may raise
  them.
- Keep them independent of the GPIO model so the two mechanisms can be tested alone.

### 5.3 DMAC at `0xF6780000`

- Reset value 0 for every word the firmware reads: `+0x4C`, `+0xA0` in particular, so
  a model that has done nothing looks idle.
- W1C: a write of `0x00010001` to `+0x58` clears bits 0 and 16 of `+0x4C`; the same to
  `+0xAC` clears `+0xA0`. **Never store the clear value** (§1.2).
- Completion: after the model has performed a command list, set bit 0 of `+0x4C` for a
  bank-A (write/local->link) list and bit 0 of `+0xA0` for a bank-B list, then raise
  INTID 403 (level, held until the guest's W1C). Bank/direction selection is the AP-side
  decode of E9215 §3.4: bank A = the list that writes into the peer page, bank B = the
  pull from the peer.
- Fail-closed: any register outside `{+0x4C, +0x58, +0xA0, +0xAC}` and the `+0x200` /
  `+0x300` channel blocks is [U]; log the access and either store reads as 0 or refuse
  visibly. Do not "implement" a bit nobody read.
- **Alias translation**: a peer operand carries the high word `8`; the AP page is at
  `0x4_03F80000`. Translate `0x8_03F8xxxx -> 0x4_03F8xxxx` (drop `0x4_00000000`) when
  the model resolves a peer address, and keep the two memories separate so nothing
  loops back into guest DRAM. The offset is [O for the constants; A for "the window
  offset is exactly 0x4_00000000" — no iATU call exists in this path].

### 5.4 Ring ownership (word by word)

The CP's page for index `idx = 2*ch + mode` is `0x03F80000 + idx<<17`; the AP's page is
`0x403F80000 + idx<<17`. Words below are **page-relative**.

| Word | Owner | Written by | Frequency |
| --- | --- | --- | --- |
| CP page `+0x2000` (head) | — | no write found in any decoded CP path [U]; the CP's consumer index lives at `+0x3CE4` | — |
| CP page `+0x2004` (tail) | AP | AP | per request |
| CP page `+0x2020 + off(i)` | AP | AP | per request, `i = tail` |
| CP page `+0x3CE0 = 1` | CP | CP, once per `(mode,ch)` | init (`0xBD2774`) |
| CP page `+0x3CE4` (receive index) | CP | **CP** | per ack (`0x55F5AA..0x55F5B6`) |
| CP page `+0x3CE8` (flag) | AP | AP | per request (publishes `1`) |
| CP page `+0x1CE0 = 1` | CP | CP, once per `(mode,ch)` | init (`0xBD28FE`) |
| CP page `+0x1CE4` (send index) | CP | **CP** | per own message (`0x5602BC..0x560320`) |
| CP page `+0x1CE8` (ack flag) | AP | AP | per consumed CP message |
| AP page `+0x4` | CP | **CP** | per ack: writes its receive index (`ctx+0x18`) |
| AP page `+0x1CE8` | CP | **CP** | per ack: publishes const `1` (`ctx+0x20`) |
| AP page `+0x20 + off(n)` | CP | **CP** | per ack: 32-byte record (`ctx+0x10`) |
| AP page `+0x0` | AP | AP | — |
| AP page `+0x2000` | AP | AP | — |
| AP page `+0x2004` | CP | **CP** | per own message: tail (`0xBD28AE`) |
| AP page `+0x2020 + off(m)` | CP | **CP** | per own message: descriptor (`0xBD28C2`) |
| AP page `+0x3CE8` | CP | **CP** | per own message: flag `1` (`0xBD28CE`) |

Rules a model must enforce (each is an assertable invariant):

1. **The CP never writes the AP's head words** (`+0x0`, `+0x2000`) and never writes the
   AP's `+0x1CE4` / `+0x3CE4` / `+0x3CE0` / `+0x2000` scratch. It writes only what the
   table marks CP.
2. **The CP never writes the CP page's own tail, slots, `+0x3CE8` or `+0x1CE8`.** Those
   are the AP's producer/flag words; a write there is the loopback artefact E9215 §8.
3. Acks advance in lockstep with consumption: one consumed request -> one 32-byte ack
   record at `slot(receive_index)`, the receive index at peer `+0x4`, const `1` at peer
   `+0x1CE8`, and a doorbell toggle after the DMA completes (`0x55FC52: bl 0xBD2380`).
4. Own messages (replies) are published with the *same* three-part shape into the peer
   HIGH window: descriptor at `slot(send_index)`, send index at peer `+0x2004`, flag at
   peer `+0x3CE8`, then a doorbell.
5. Indices are 4-byte little endian, mod 62; a mismatched producer index (a tail that
   jumps) must be refused, not wrapped.
6. The ack record's **content** is the 32 bytes starting at the CP's own `+0x3CE4`
   (`0x55FB76: strd r1,r4,[…]` with `r1 = page + 0x3CE4`, length `0x20`). Because the
   AP's ack consumer reads only `+0x00` and `+0x14` and never compares them
   (E9215 §3.6), only the copy, the index and the tail/flag publish are load-bearing
   [O for the copy; U for why the record starts at the index word].

### 5.5 Fail-closed rules

- Unmodelled DMA list kind -> set the model's error bit / refuse with a log line; never
  perform a partial copy (E9214 §4.2 is the failure this avoids).
- Any `(ch, mode)` other than the four decoded pages, any `idx > 3` -> refuse.
- Any peer address whose high word is not `8` -> refuse (it is neither the AP page nor
  the CP page).
- Any local CP-page access from the DMAC (a list whose "peer" operand resolves inside
  `0x03F80000..0x03FFFFFF`) -> refuse: that is the loopback the model exists to prevent.
- Unregistered destination qids: let the guest's own send core fail (`0x5595D0`
  error path). Do not synthesise a delivery and do not synthesise a reply.
- Never write `snd_init_done` from the model: it is guest code's byte, set only by
  290 or the P17.2 sample.

### 5.6 Loopback shadow

Keep a shadow buffer for each CP page. The model's DMAC writes peer-bound bytes into
the shadow, never into guest DRAM, and the CP reads its own page only from guest
memory; the AP side keeps its own `cp-peer` shadow (E9215 §5). Two shadows, two
pages, one translation (`0x8_` -> `0x4_`). A single shared buffer is the failure mode
that produced E9215 §8's self-acknowledging AP.

---

## 6. First observer-free probe (no peer)

Purpose: prove that the ring and the handshake are *inert* without a peer, and pin the
init-time values a later run will differ from. No gdbstub, no monitor stop, no stepping
(E9211); the only HMP interaction is the harness's own `pmemsave` list.

```
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/analysis/cp-ap-link-probe-1 \
  --timeout 10 --dump-klog \
  --dump-mem 0x019CA568:0x30:cp-link-state \
  --dump-mem 0x03F80000:0x80:cp-ring-page0 \
  --dump-mem 0x016ADE20:0xB0:cp-ring-ctx
```

Defaults matter: `a6700_cp_run` loads `cp-fw/tomco.txt` and `run/fat/Backup.bin`
(`tools/research/a6700_cp_run.py:56`, `:57`; the machine arguments at `:301`/`:302`), so
this run *does* execute the 14 user-init routines and therefore `PCIEIF_INIT` and
`PCIDMA_INIT` (E9217 §1). The probe is therefore a test of "init ran, peer absent", not
"init never ran". `--dump-after <s>` moves the dump later if the init has not finished at
the timeout (E9221 used 45 s for its late windows).

Expectations, all falsifiable:

| Window | Expectation | Why |
| --- | --- | --- |
| `0x03F80000 + 0x00..0x7F` | **all zero** | this is the LOW head/tail (`+0x0`, `+0x4`) and the first three LOW slots; nothing writes them without a peer, and the HIGH window starts at `+0x2000` outside the dump [O] |
| `0x03F83CE0` (optional 4th window, `0x03F83CE0:0x10`) | `{1, 0, 0, 0}` | `+0x3CE0 = 1` and `+0x3CE4 = 0` written by `0xBD2706` [O] |
| `0x019CA570` | **`0`** | no INTID 290, `P17.2 == 0` at the sample; `0x560654` never runs. Already observed `0` at 10/25/45 s in five runs, with `0x019CA574 = 0x016ADF80` (E9221 §5) [O]; this probe re-reads it beside the ring windows |
| `0x019CA568` / `0x019CA56C` | `1` / `2` | `0xBD235C` [O] |
| `0x016ADE20 + 0x00..0xB0` | the two mode-0 entries, first three words `{idx = 2*ch, ch, 0}`, the peer addresses of §2.1, `+0x28 = 0x03F80000 + idx<<17`, `+0x30 = 0x03F82000 + idx<<17`, `+0x4C = 1` | `0xBD2706` [O for the writers; I for "reached in a 10 s window"] |
| CP UART / klog | `PCIeIF Trigger to other chip` present, `PCIeIF Trigger from other chip` absent | `0x55E8E6` logs the first unconditionally, `0x56068C` only from `0x560654` [O] |

If the context window is zero while the first log line is present, the run stopped
between `0x55E8C2` and `0xBD23E2` — a real finding, not a probe failure. If the first
log line is absent, the user-init gate did not run and every window is zero.

A stock run ends later in the INIT1 data abort (PC `0xC0135E`, E9217 §1.3), which is
*after* user-init routine 5 (`PCIEIF_INIT`), so the abort does not invalidate any window
above. `--mmio-stop` may stay at its default (`on`): E9218 §3 records no unmapped access
before that abort with the stock inputs, and both PCIe windows are mapped as storage in
the current machine (§1.2). `--pcie-ep-respond` is unrelated: it is the *loader-stage*
handshake cell at `0x00107F00` and needs `--loader-exec`.

The discriminating follow-up (needs the peer model, not this probe): raise INTID 290
once after `PCIeIF Trigger to other chip`, then expect the `from other chip` line and
`0x019CA570 == 1`.

---

## 7. Corrections, open issues and assumptions

Corrections to the working notes this document supersedes in detail:

1. `0x9061003C` is not named anywhere in `cpapp-b.bin` (§3.3). Treat every CP answer to
   it as [A] (E9215 §3.8 is the AP's contract, not the CP's code).
2. The routing predicate is not "bit 31 and any of bits 28..30"; the tested combination is
   `bit31 && (bits28..30 != 1)` (skip the public-queue test) versus everything else
   (run it), and the public-queue test's failure mode is the
   "unfetched dynamic queue" error, not a dispatch (§3.2).
3. The CP's receive-ack publishes a 32-byte record to the AP's **LOW** window slot
   (`ctx+0x10` = peer `+0x20`) while its own messages go to the AP's **HIGH** window
   (`0xBD2822`). Earlier shorthand that used one window for both directions is wrong.

Open issues, in the order they block a working link:

1. **Pin -> INTID wiring is unknown and must stay unmodelled** (§1.3). The model gets
   explicit 289/290 edges and an explicit `P17.2` level; nobody derives one from the
   other.
2. **What asserts the CP's `P17.2`.** The AP's `P17.4`/`P17.3` reads and the CP's
   `P17.2` sample are documented separately (E9215 §3.7 / this §1.4); the physical
   wire is [U].
3. **DMAC per-channel registers.** Only `+0x4C/+0x58/+0xA0/+0xAC` are decoded; the
   `+0x200`/`+0x300` blocks are written through the descriptor table
   (`0x016AE0C0`) and never read back by a decoded path [U].
4. **Bank selection inside the CP.** The CP's `0xBD2288`/`0xBD22F0` start a list with a
   mode argument; whether that is the AP's bank A (write) / bank B (pull) split is [I],
   not decoded in the CP image.
5. **The DMAC completion -> sender wake path** (§4 item 5) is [U]; the ISR is the only
   handler.
6. **The ack record's 32-byte origin** (§5.4 rule 6): copying it is [O]; its first word
   being the receive index is [O]; why it starts there is [U].
7. **The `0x92850750` / `0xBDFB16` helper** (`0x559CB0`) is a send variant not fully
   decoded; the site is [O], the delivered shape is [U].
8. **The PHY** (`0xF11C0000`) is a pointer only: nothing in the image reads or writes it
   on the observed path, so a model should leave it unmapped and fail closed until an
   access appears (§1.1).

Assumptions used above and not derivable from the image:

- [A] The peer translation offset is exactly `0x4_00000000` (bit 34 -> bit 35).
- [A] `1` in a flag word means "data available" and a DMA copy of the const-1 word is
  how it is published; the AP consumer's behaviour is [O] (E9215 §3.3), the CP's
  producer side is [O] for the address and [I] for the meaning.
- [A] `P17.2 = 1` means "the peer is ready"; the code only tests for the value 1.
- [I] A received request whose destination id has no live consumer fails in the CP's own
  send core (the "unfetched dynamic queue" error is one observable failure); the decoded
  branch structure is [O], the runtime failure is [I].
