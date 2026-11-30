# E9290 - ILCE-6700 AP: the VFX completion is a DMA-port busy/done protocol, and the mix's comp queue has no seed writer; E9286's two windows do not reach it

Date: 2026-11-30. Static analysis only: no QEMU run, no camera, USB, SD or host `/dev/mem` access,
no Ghidra rename, retype, save or re-analysis. Follows E9286 (`9286-a6700-ap-vfx-mix-pages.md`,
unknowns #1 and #2). Labels: **[O]** observed in bytes or Ghidra decompile output; **[I]** inference;
**[A]** assumption or proposal; **[U]** unknown.

**Result.**

1. **The comp consumer is `FUN_ffffffc0011c4114` [O].** It is the OSD-mix message handler
   (`vdt_flow_osd_mix.cpp:0x126`, log `m_wait_vfx_comp_queue.empty()`). It returns `3` before
   doing anything when the comp count at `flow+0x18B0` is zero. It pops the head entry, and only
   then starts the next mix (`FUN_11c3550`) and pushes the started job into the same queue.
2. **The queue is not a hardware completion queue.** The only code that writes the comp count
   is `FUN_11c4114` itself, and it only does so after the count is already non-zero [O]. No other
   function in the OSD flow writes `+0x18B0` (§3.3). So the first job cannot be pushed by the
   code path that the decompile shows **[I]**; the seed is **[U]** (§6, open question 3).
3. **The completion producer is a message, and the message id is shared [O].** The VFX completion
   callback `LAB_ffffffc0011c42e4` posts a 16-byte `{status, ctx}` body with id `0x827E073F`.
   The same id is used by the flow's own `SendSetOsdComp` (`FUN_11c2fa0`) and by the
   `send_osd_notify_comp_info` path. The comp handler pops on *any* message of that id, and does
   not read the status **[O]**. So the completion does not gate the pop on its own; the count gate does.
4. **The hardware-facing trigger is a DMA-port busy/done protocol** on the port blocks at the
   VFX unit base pages `0xF3000000`, `0xF3010000`, `0xF3100000` (+`0x200..0x400`), not on the
   `+0x1000` VFX pages that E9286 windowed. The port `+0x00` bit 0 is set by software as GO and
   is never cleared by any decoded software path, so its clear is hardware-owned **[I]**. The
   `+0x04` bit 31 flag is read as done/error **[I]**. The exact clear point and the interrupt
   (if any) are **[U]**.
5. **Decision on E9286's windows.** `vfx-unit-window` (`F3001000/F3011000/F3101000`) is
   **irrelevant** to completion: the port blocks are at `+0x200..` of the base pages, which
   neither window covers. `aif-window` covers `F30A1000`, which contains the AIC port blocks
   `F30A1200/F30A1280` that the boot writes with GO `0x21` (E9286 §2.3). As plain storage that
   GO bit would never clear, so the window is **insufficient and hazardous** for that page. Neither
   window produces completion. **No completion contract is justified yet** (§5).
6. **E9286 unknown #2 is answered for this chain.** `F280C000 +0x100/+0x110` is not in the
   port table that the poll reads, and no loop in the decoded completion path reads it **[O]**.
   Other pollers in the AIF census are not excluded **[U]**.

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/av-cam.bin` | 13,805,416 B (flat run input); v2 Ghidra VA = flat offset + `0xffffffc001000000` (`tools/research/a6700_address_map.py` note: flat `f` = `base + f` for v2) |
| Ghidra `av-cam-a6700-v2.elf` | AArch64 `v8A` variant (loader guess; `variant_ambiguous`, candidates `AppleSilicon`/`v8A`). Read-only `get_functions` (decompile, callers, callees), `search_strings`, `find_functions` |
| E9286 | `docs/evidence/9286-a6700-ap-vfx-mix-pages.md` (unknowns #1, #2; windows in §6) |
| Static scripts | `artifacts/a6700-boot/analysis/vfx_comp_xref_scan.py`, `vfx_comp_disasm.py`, `vfx_completion_check.py` (git-ignored, §8) |
| Machine code | `emulators/qemu-a6700/hw/arm/sony-a6700.c`: the `a6700-f2` catch-all at `:10871` is `create_unimplemented_device("a6700-f2", 0xF2000000, 0x04000000)` (read-as-zero). No VFX or port model exists. `:570` mentions `0xF30A0000` as a separate work-DMA fill engine (not the port blocks). |

**Address convention [O].** All addresses below are Ghidra v2 VAs (`0xffffffc0…`). File offset =
VA − `0xffffffc001000000`. The `DAT_ffffffc001bdb830` port table is at file `0xBDB830`.

## 2. Traced chain (static, v2 addresses)

### 2.1 Consumer and its queue [O]

| Step | Address | Fact |
| --- | --- | --- |
| Wait string (OSD) | `0xffffffc001427cec` | `[VDT][OSD ]: flow[%d]m_wait_vfx_comp_queue.empty()` |
| Wait string xref | `0x11c42b4` (`adrp x3` + `add x3,x3,#0xcec`) | in `FUN_ffffffc0011c4114` |
| Consumer | `FUN_ffffffc0011c4114` (`0x11c4114`, 464 B) | registered in the `FUN_11de6ac` table as `param_1[0x337]` |
| Dispatch guard | `*(msg+4) == flow+0x140` | message id/type check |
| Empty gate | `if (flow+0x18B0 == 0) { log "…empty()"; return 3; }` | **before** any start or pop |
| Pop | head = `*(flow+0x18C0 + rd*8)`, `rd` at `+0x18B8`; `count` at `+0x18B0` decremented | entry = in-pin handle |
| Out push | `+0x1740/+0x1744`, ring at `+0x1750` | |
| Start | `if (flow+0x17F8 != 0) { FUN_11c3550(flow+0x98, req=*(flow+0x1808+rd*8)); … }` | input queue `+0x17F8` count, `+0x1800` rd, `+0x1808` ring |
| Re-push | `flow+0x18B4` (wr), ring `+0x18C0 + wr*8`, `count +0x18B0 = count+1` | the started job becomes the "waiting" entry |

The BRANCH flow has the same shape: `FUN_ffffffc0011ba750` (`0x11ba750`), wait string
`0x425b9a`, xref site `0x11ba8b0`, count at `+0x1008`, handler table entry in `FUN_11deb7c`.
It is not traced further here **[U]**.

### 2.2 Start path [O]

| Step | Address | Fact |
| --- | --- | --- |
| Start | `FUN_ffffffc0011c3550` (`0x11c3550`, 628 B) | log `exec vfx_start(effect:%s)`; builds a 0x360-byte block (`FUN_102f67c` zero-fill), 5 layer descriptors |
| Completion descriptor | `local_40 = 2`, `local_38 = &LAB_ffffffc0011c42e4` | passed as `&local_40` to the ddl entry |
| ddl entry | `FUN_ffffffc0012e42b4` (`0x12e42b4`, 1,212 B) = `ddl_VfxEffectTransferStart` | `FUN_12e5f34` stores the descriptor (`*param_2 = 2` type, callback at `+8`) |
| Store | `FUN_12e5f34` → `FUN_12e5fb4`, `FUN_12e6168`, `FUN_12e9c70` → `FUN_12e9d10` | per-unit slot at `DAT_ffffffc001bfddd0 + unit*0x360` (`0x12e43ec` `add x25,x25,#0xdd0`) |
| Program | `FUN_12e5fb4` → `FUN_12e6668` | per-layer 0x70 blocks |
| Synchronous poll | `FUN_12e42b4` ends with `FUN_12e3a4c(unit, 0x2300000)` | immediate port poll after programming |
| Port poll | `FUN_12e3a4c` → `FUN_12ea050(hw, family)` (`0x12ea050`) → `FUN_120fc08` / `FUN_120fc88` / `FUN_1212a50` | nonzero return logs and returns |
| Sweep | `FUN_12ea278(unit)` (`0x12ea278`), called through a `thunk` at `0x12e663c` (the function containing that call site was not decoded) | for ports with state `DAT_bb5728[family*0x1C + i] == 1`: `FUN_12212c9c` (start), else `FUN_12212abc(…,0)` |
| Port submit | `FUN_1212838` (`0x1212838`) | returns `0xFFFFFFFD` (busy) if `FUN_120fc08(port) & 1`; writes config and shadows, then `FUN_12212c9c` |

### 2.3 Port register block (the trigger) [O]

The port table is `DAT_ffffffc001bdb830` (file `0xBDB830`), stride `0x18`, qword 0 = the port
register base (32-bit physical address, sign-extended). Verified by
`artifacts/a6700-boot/analysis/vfx_completion_check.py`:

| idx | qword 0 (port base) | page |
| --- | --- | --- |
| 0 | `0xFFFFFFFF_F30A1200` | AIC `F30A1000` page |
| 1 | `0xFFFFFFFF_F30A1280` | AIC `F30A1000` page |
| 2..11 | `F30B1200/1280`, `F30C1200/1280`, `F31A/B/C 1200/1280` | AIC cluster |
| 12..16 | `F3000200, 0280, 0300, 0380, 0400` | VFX base page `F3000000` |
| 17..21 | `F3100200, 0280, 0300, 0380, 0400` | VFX base page `F3100000` |
| 22, 23 | `F3010200, F3010280` | VFX base page `F3010000` |

The poll family selects `idx` ranges: `family 1 → 12..16`, `family 2 → 17..21`, `family 0 → 22..`
(`FUN_12ea050`, `FUN_12ea278`).

Port block semantics (decoded from `FUN_120fc08`, `FUN_120fc88`, `FUN_120fb74`, `FUN_120f4ac`,
`FUN_120f6a0`, `FUN_1212c9c`, `FUN_1212838`):

| Offset | Bits / fields | Software use |
| --- | --- | --- |
| `+0x00` | bit 0 | **GO/BUSY**. `FUN_120fb74` sets it (`|= 1`); `FUN_120fc08` reads it as busy; `FUN_1212c9c` refuses a start when it is set. No decoded software path clears it → hardware clear **[I]** |
| `+0x00` | bits 1..5, 11, 12, 16..19 | config from `FUN_120f4ac` (`local_4`, which never sets bit 0) |
| `+0x04` | bit 31 | read by `FUN_120fc88`; `FUN_12ea050` treats it as an error/done flag when stuck **[I]** |
| `+0x0C` | descriptor address | from `param_2+0x14` (`FUN_120f4ac`) |
| `+0x18..+0x6C` | config shadows | `FUN_120fa80`, `FUN_120fae8`, `FUN_120f4ac` |

**Boot evidence [O]** (E9286 §2.3 histogram): `F30A1000 +0x200 = 0x10` and `+0x280 = 0x21`, i.e.
port `F30A1200` with config `0x10` and port `F30A1280` with `0x21` (bit 0 GO + bit 5). The F30A1000
page is therefore already exercised by the boot-time port submit (`FUN_1212838`).

### 2.4 Completion callback and posting [O]

`LAB_ffffffc0011c42e4` (`0x11c42e4`, file `0x1C42E4`; no Ghidra function, a branch target after
`FUN_11c4114`):

```
mov  x8, #0x1000000000000 ; movk x8, #0x10, lsl #32 ; movk x8, #0x1384, lsl #16 ; movk x8, #0x200b
mov  w9, w0 ; bfi x9, x1, #0x20, #0x20          ; payload = {status (w0), ctx (x1)}
str  x8, [sp, #-0x20]!  ; stp x9, x30, [sp, #8]
mov  x0, sp ; mov w1, #0x10 ; mov w2, #0x827E073F   ; (-0x7d820000 movk #0x73f)
bl   FUN_ffffffc0011e3aa8                        ; message send, id 0x827E073F
```

`FUN_11e3aa8` (`0x11e3aa8`) copies the 16-byte payload (`FUN_1094f40`) and sends it to the queue
with id `w2 = 0x827E073F` (`FUN_10977fc`). The consumer is `FUN_11c4114` (§2.1).

**Shared id [O].** `0x827E073F` is also the id of `FUN_11c2fa0` (`SendSetOsdComp`, log at
`:0x24A`, `FUN_11e39c8(&body, 0x10, 0x827e073f)`), of the `send_osd_notify_comp_info` call at
`FUN_11c3b0c` (`FUN_127a0dc(0x61003c, …, 0x827e073f)`), and of `open_unit` in `FUN_11c37c4`
(`FUN_127a8a0(…, 0x827e073f)`). The comp handler therefore pops on self-sent messages as well.

### 2.5 Who invokes the callback [U]

The stored descriptor (type 2, callback `LAB_11c42e4`) is **not** invoked in any decoded
function. Candidates not yet decoded: `FUN_12e6e0c` (called by the sweep `FUN_12ea278` with the
ready mask), the tail of `FUN_12e9d10`, and any IRQ or thread path that reads the per-unit slot
`DAT_bfddd0 + unit*0x360`. `thunk_FUN_12dfd80` was checked and is a **log** sink (it builds a
0x14-byte record and sends it through `FUN_12dfe84` → `FUN_102f028(0x8f013a, …)`), not the
completion dispatch. So "which code calls the callback, and when" is the open point (§6.1).

## 3. Trigger, decision and what the machine can model

### 3.1 Trigger [I/U]

- **[O]** SW sets `port+0 bit 0` (GO) via `FUN_120fb74` and refuses to re-start while it is set
  (`FUN_1212c9c`, `FUN_1212838`).
- **[O]** No decoded SW path clears bit 0. The completion therefore depends on a hardware clear
  of bit 0 (DMA done) **[I]**; the exact event, timing and whether an interrupt accompanies it
  are **[U]**.
- **[O]** Stuck-high bit 0 (or bit 31 of `+0x04`) for six consecutive polls is treated as an
  error by `FUN_12ea050` (returns `2`, `FUN_12dfd80` log).

### 3.2 What the machine can model faithfully [I]

- A **busy/done protocol** on `port+0 bit 0` is guest-visible MMIO. It can be modelled only if the
  done source is known. The done source is the DMA engine (not modelled) and the hardware
  behaviour of bit 31 **[U]**. A completion made to "happen" after N polls is **fabrication**
  (AGENTS.md §4: no fabricated completion) and is not proposed.
- The **comp count seed** (§3.3) is software state, not MMIO. If the seed is missing, no VFX
  completion can help, because the start itself is gated.

### 3.3 The comp-count gate is the first blocker to rule out [O/I/U]

- **[O]** `FUN_11c4114` returns `3` when `flow+0x18B0 == 0`, before the start branch.
- **[O]** The only writes to `flow+0x18B0` in the OSD flow are inside `FUN_11c4114` itself
  (`count-1` on pop, `count+1` on push, both after the zero check). `FUN_11c26d4` (`0x11c26d4`,
  the request handler) reads `+0x18B0` at its line 141 and resets the input and out queues, but
  does not seed the count. `FUN_11c37c4` (`run_osd0`), `FUN_11c2b58`, `FUN_11c3fa0`, `FUN_11c4328`
  and `FUN_11e1074`/`FUN_11de6ac` (construction) do not write it.
- **[I]** With count = 0 at the first comp message, the mix never starts, whatever the VFX does.
  The live value of `flow+0x18B0` (zero from allocation, or garbage) is **[U]** (§6.3).
- **[U]** The E9286 claim "blocked on the VFX completion" is not backed by any recorded run:
  a grep of `artifacts/a6700-boot` for `m_wait_vfx_comp_queue` and `exec vfx_start` returns no
  receipt (app logs are not captured in those run directories).

### 3.4 Decision on E9286's two windows

| Window | Covers | Completion relevance | Verdict |
| --- | --- | --- | --- |
| `vfx-unit-window` (`F3001000`, `F3011000`, `F3101000`) | `+0xFC`, `+0xC0..+0xC8` writes (`FUN_12e1e4c`, `FUN_12e1b4c`) | **none**: the poll and submit touch `+0x200..+0x400` of the base pages, not `+0x1000` | **irrelevant** to completion; harmless write-side only |
| `aif-window` (`F280B000..F280D000`, `F30A1000`) | AIF config, and the AIC port blocks `F30A1200/1280` | **GO bits**: plain storage keeps `+0x280 bit 0 = 1` forever → busy stuck → the six-poll error path | **insufficient** (the VFX port pages `F3000000/F3010000/F3100000` are in neither window) and **hazardous** for `F30A1000` |

Neither window produces a completion. The VFX port pages `F3000000/F3010000/F3100000` remain in the
`a6700-f2` catch-all, which reads the busy bit as `0` (idle). That baseline is itself a silent zero
**[I]** and must not be widened silently (AGENTS.md §4).

### 3.5 Decision

**Do not implement a completion or any new window yet.** The next decision needs two observations
(§7, rows R2 and R3): whether the comp handler is reached with count 0, and whether any port GO
write is ever issued in a run. The static analysis does not justify a completion contract.

## 4. Minimal contract (shape only, not proposed for implementation) [A]

Only after the done source is decoded (§6.1, §6.2). If the decode confirms a hardware clear of
bit 0 at DMA done:

| Item | Shape |
| --- | --- |
| Port blocks | the 12 VFX ports in §2.3 (idx 12..23), plus the F30A1200/1280 AIC ports as a separate option |
| `+0x00 bit 0` | SW write of bit 0 = 1 sets BUSY; the model clears it at the decoded done event; writes of bit 0 = 0 are ignored while BUSY |
| `+0x04 bit 31` | the decoded done/error flag; W1C only if the decode shows it |
| Interrupt | none assumed; if the decode shows one, its GIC INTID is a separate row |
| Default | off; the `a6700-f2` catch-all remains the default for every other page |

## 5. Observer-free acceptance rows and the discriminating run [A]

Per E9211 and AGENTS §4, observer-free runs first (no gdbstub, no single-stepping, via
`tools.research.a6700_run`). The QEMU TB trace (`tools.research.qemu_tcg_trace`) is an accepted
observer for PC reachability because it does not stop the guest.

| Row | Check | Pass / reading |
| --- | --- | --- |
| R1 | control: current baseline, no new windows, `--mmio-stop off` | reproduces the present stop; record the stop PC |
| R2 | TB-trace PC reachability: `0x11c4114` (comp handler entry), `0x11c3550` (start), `0x12e42b4` (ddl start), `0x12ea050` (port poll), `0x11c42e4` (callback) | **reading A**: `0x11c4114` reached, `0x11c3550` not → count gate (§3.3) is the blocker; **reading B**: `0x11c3550` reached, `0x11c42e4` not → the callback invoker is missing (§6.1); **reading C**: `0x11c4114` not reached → message dispatch |
| R3 | GO writes: a log-only read of the existing `a6700-f2` unimp log for writes to `F3000200..0400`, `F3010200/0280`, `F3100200..0400`, `F30A1200/1280` | any GO (bit 0 = 1) write observed; the value and PC of the writer |
| R4 | the `flow+0x18B0` value at the first comp message | a TB-trace read is not available; take this from the R2 run's memory dump only if a page-level dump of the flow object is authorised (not in standing scope) |

**Discriminator.** R2 decides which blocker is first. R3 decides whether the port protocol is even
reached. Only after R2 reading B does a port-done model (§4) become the next step.

## 6. Open questions

1. **[U]** Which code invokes the stored completion callback (type 2, `LAB_11c42e4`)? Next:
   decompile `FUN_12e6e0c`, the tail of `FUN_12e9d10`, and search for the indirect call through
   the per-unit slot (`DAT_bfddd0 + unit*0x360`, desc at `+8`). The scanner found only the
   `0x12e43ec` site for `0xFFFFFFC001BFDDD0`; the other slot offsets need a base-register scan.
2. **[U]** Does hardware clear `port+0 bit 0` at DMA done, and what sets `port+4 bit 31`
   (done or error)? The software side is decoded; the register contract is not in the repo.
3. **[U]** Who seeds `flow+0x18B0` (the comp count) before the first start? No writer was found in
   the OSD flow. Check the live value (R2 reading A) and the allocation/zero-initialisation of the
   flow object (`FUN_11dc924` caller chain).
4. **[U]** Is the BRANCH flow (`FUN_11ba750`, count `+0x1008`) seeded the same way?
5. **[U]** E9286's `+0x1000` VFX-page offset applies to the `DAT_13f12c0` accessors; the port table
   uses base pages without `+0x1000`. Confirm which pages the port submit actually writes
   (decompile `FUN_120f4ac`'s caller chain, or R3).
6. **[U]** E9286 unknown #2 (`F280C000 +0x100/+0x110`): not in the port table; a poll that reads them
   has not been identified in this chain. Other AIF pollers are not excluded.
7. **[U]** The AArch64 `v8A` variant versus `AppleSilicon`: all decodes here use the loader's
   `v8A` guess (`variant_ambiguous`). The raw bytes were decoded with capstone `ARM64` (little
   endian), and the prologues match, but a variant check (`variant=`) was not run.

## 7. Exact commands

```
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/vfx_comp_xref_scan.py ffffffc001425b9a ffffffc001427cec ffffffc001bfddd0
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/vfx_comp_disasm.py ffffffc0011c42e4 40
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/vfx_completion_check.py
```

Ghidra (read-only, shared `av-cam-a6700-v2.elf`): `search_strings` for `m_wait_vfx_comp` and
`vfx_comp`; `get_functions` with `decompiled_code,callers,callees` for `0xffffffc0011c4114`,
`0xffffffc0011ba750`, `0xffffffc0011c3550`, `0xffffffc0011c26d4`, `0xffffffc0011c37c4`,
`0xffffffc0012e42b4`, `0xffffffc0012e3a4c`, `0xffffffc0012ea050`, `0xffffffc0012ea278`,
`0xffffffc0012e9d10`, `0xffffffc001212838`, `0xffffffc00120fc08`, `0xffffffc00120fc88`,
`0xffffffc00120f4ac`, `0xffffffc00120fb74`, `0xffffffc0012e6668`, `0xffffffc0012e6e0c` (not yet decoded).

Not run: QEMU, the full suite, `knowledge_map build`, `render_research_status --write`, any commit.

## 8. Static checks and receipts

- `artifacts/a6700-boot/analysis/vfx_comp_xref_scan.py` (git-ignored): adrp+add/ldr/str xref scanner over the flat image.
- `artifacts/a6700-boot/analysis/vfx_comp_disasm.py` (git-ignored): AArch64 disassembly of a flat range.
- `artifacts/a6700-boot/analysis/vfx_completion_check.py` (git-ignored): re-derives the port table, the two wait-string xref sites, and the callback message id. Last run:

```
PASS port-table idx12 ptr=0xf3000200
PASS port-table idx13 ptr=0xf3000280
PASS port-table idx14 ptr=0xf3000300
PASS port-table idx15 ptr=0xf3000380
PASS port-table idx16 ptr=0xf3000400
PASS port-table idx17 ptr=0xf3100200
PASS port-table idx21 ptr=0xf3100400
PASS port-table idx22 ptr=0xf3010200
PASS port-table idx23 ptr=0xf3010280
PASS port-table idx1 base F30A1280 (AIC)
PASS adrp x3 at 0xffffffc0011ba8b0
PASS add x3,x3,#0xb9a within 3 words of 0xffffffc0011ba8b0
PASS adrp x3 at 0xffffffc0011c42b4
PASS add x3,x3,#0xcec within 3 words of 0xffffffc0011c42b4
PASS callback sets w2=0x827e073f
PASS callback bl FUN_11e3aa8
RESULT PASS
```

Scanner output (`vfx_comp_xref_scan.py`): `0xffffffc0011ba8b0` (`add x3,x3,#0xb9a`) and
`0xffffffc0011c42b4` (`add x3,x3,#0xcec`) are the only sites for the two wait strings;
`0xffffffc001bfddd0` has one site at `0xffffffc0012e43ec` (`add x25,x25,#0xdd0`); the scanner
finds no adrp-pair site for `0xffffffc0013271f0` (a type-name string, not used as data).

No commit. No shared doc, generated file, machine code, or test was edited.

## 9. Discriminating run (R2, TB-trace PC reachability)

Date: 2026-11-30. One QEMU snapshot boot per run dir, no camera, USB, SD or host `/dev/mem` access,
no machine change, no build, no knowledge-map build. Labels as above.

### 9.1 PA and VA conversions [O]

- Flat slide: `tools/research/a6700_address_map.py:366` sets `flat_base_ghidra = 0xFFFFFFC001000000`
  for `av-cam-a6700-v2.elf`. So flat `f = VA - 0xffffffc001000000`.
- **Trap:** the v2 ELF stores flat `f` at ELF file offset `f + 0x1000`. The `convert --from ghidra`
  command prints the ELF offset (`0x1c5114` for `0xffffffc0011c4114`), not the flat offset. The
  flat offset is the one used for PA and for the receipt bytes below.
- Load PA: `loader,...,addr=0x401000000` (summary argv of `run-cp-adfstatus-011a1`), so `PA = 0x401000000 + f`.

| Label | Ghidra VA | flat `f` | load PA (`0x401000000 + f`) |
| --- | --- | --- | --- |
| comp handler `FUN_11c4114` | `0xffffffc0011c4114` | `0x1c4114` | `0x4011c4114` |
| start `FUN_11c3550` | `0xffffffc0011c3550` | `0x1c3550` | `0x4011c3550` |
| callback `LAB_11c42e4` | `0xffffffc0011c42e4` | `0x1c42e4` | `0x4011c42e4` |

Cross-check against existing receipts [O]:
- `artifacts/a6700-boot/analysis/vfx_completion_check.py` (run in this session) PASSes on the flat bytes at
  `0x1c42e4` (`callback sets w2=0x827e073f`, `callback bl FUN_11e3aa8`), which confirms `f = VA - base`.
- Port table `DAT_ffffffc001bdb830` = flat `0xbdb830`; qword at `+12*0x18` reads `0xfffffffff3000200`
  in `av-cam.bin`, matching the E9290 §2.3 entry `idx12 ptr=0xf3000200`.
- Function extents agree: `FUN_11c4114` is 464 B, `0x1c4114 + 0x1d0 = 0x1c42e4`, so the callback starts
  exactly where the comp handler ends.

**Guest PC basis [I].** The exec log records guest virtual PCs. The arm64 linear map of DRAM at
`0x400000000` (`a6700-pciedma: ... DRAM 0x400000000+0x100000000`, `run.out`) gives
`0xffffffc000000000 + (PA - 0x400000000)`. For these PAs that equals the Ghidra VA (`0xffffffc0011c4114`
= `0xffffffc000000000 + 0x11c4114`). So the guest PC of each TB is the Ghidra VA, not the PA.

### 9.2 Command

Base: `summary.json` argv of `run-cp-adfstatus-011a1`, copied verbatim, with three substitutions:
the QEMU binary is `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-d4018161` (sha256
`d40181614eb9358a719c958475c5050b0187a6c95bc45f8b426fe78d32c0b59f`, the newest snapshot with the full AP
reply chain, E9293); the run-dir paths point to the fresh dir; the emmc overlay is created with
`qemu-img create -f qcow2 -b artifacts/a6700-boot/emmc-full-live2.img -F raw` (E9293 base). The
`kemco.emu.txt` is the runner's rewrite of `kemco.txt` (`console=ttynull0` to `console=ttyAMA0,460800
earlycon=pl011,0xf1000000`), byte-identical to the prior run's file. Added options:
`-d exec,nochain -D <dir>/tb.log -dfilter <list>`.

| Run dir | `-dfilter` list | Wall bound | End |
| --- | --- | --- | --- |
| `run-vfx-tbtrace1` (run 1) | `0x4011c4114+0x400,0x4011c3550+0x400,0x4011c42e4+0x200` (PA basis) | intended 120 s; the `perl alarm` did not stop QEMU | 315 s wall; SIGTERM sent to its own PID (78633, child of my wrapper shell) |
| `run-vfx-tbtrace1b` (run 2) | `0xffffffc0011c4114+0x400,0xffffffc0011c3550+0x400,0xffffffc0011c42e4+0x200` (VA basis) | 120 s; watchdog SIGTERM to its own PID (`watchdog.txt`) | 120 s wall, `exit=0` |

Run 2 is the one change from run 1: the filter basis moved from PA to the guest PC, which is the basis
`-dfilter` matches. The `-dfilter` list was not changed otherwise. The `-d help` check confirms `exec` and
`nochain` exist, and the binary carries the `Trace %d: %p [...]` format.

### 9.3 Evidence

| Check | Run 1 (`run-vfx-tbtrace1`) | Run 2 (`run-vfx-tbtrace1b`) |
| --- | --- | --- |
| `tb.log` bytes | 371 | 210 |
| `Trace` lines (any PC) | 0 | 0 |
| device lines in `tb.log` | 9 `a6700-gpe0` (CMF ring, `draw #1 fill16 op=0xe1 640x480`) | 6 `a6700-gpe0` (CMF ring, no draw) |
| `uart0.log` last guest stamp | `[UDTR_MEDIA] end` (34,916 B, same size as the E9288 prior run) | `[ 15.440859]` FAT-fs `cnflasha22` (the prior run's cp-reply stamp) |

Per-PC first hit: **none** for `0x11c4114`, `0x11c3550`, or `0x11c42e4` in either run [O]. No TB
context lines exist to quote.

### 9.4 Answer to the discriminating question

- **[O]** Neither the comp handler (`0x11c4114`), the start (`0x11c3550`), nor the callback (`0x11c42e4`)
  was logged as executed in run 2. Run 1 is not evidence on this question, because its filter basis
  (PA) never matches a guest PC.
- **[O]** The furthest point observed is the cp-reply stage, guest about 15.4 s (kernel and FAT mount
  stage). The prior summary's next gate, `pcieif-send`, is due at 245.425 s guest, and that is the
  first point where the AP-side flow is expected to advance in these runs.
- **[I] Answer: inconclusive; neither reading A nor reading B is established.** The reading that fits
  the observation is "neither reached", which is reading C's form ("the OSD flow itself is not
  entered in the window"). This does not prove the comp count gate or the callback invoker; it only
  says the window ended before the OSD path could run.
- **Not established:** that `-dfilter` actually emits lines for these PCs when they run. No control filter
  was run (run 2 is the only VA-basis run and a control would be a third run), so "zero hits" is unproven
  as a negative for the filter mechanism.
- No pixel content is claimed. The OSD frame, comp count `flow+0x18B0`, and port GO writes (R3, R4)
  were not observed.

### 9.5 Next boundary

1. A control run with the same VA-basis filter plus a PC known to execute at boot (for example the
   kernel entry in `vmlinux-kallsyms.elf`, which runs in the first seconds), to show `-dfilter` emits
   `Trace` lines in this build. Run it with a wall bound long enough for guest t > 245 s (the
   `pcieif-send` deadline), since exec logging slows the guest, or accept a window that stops before
   the av-cam path.
2. Only then repeat R2 over that window and record the first-hit PCs.
3. R3 (GO writes to the port blocks, from the existing `a6700-f2` unimp log) stays open and is
   independent of this run.
