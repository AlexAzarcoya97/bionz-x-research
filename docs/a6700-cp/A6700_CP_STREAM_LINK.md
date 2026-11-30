# A6700 CP stream-link (`0xF480`/`0xF483`-`0xF485`/`0xF493`) and `pbl_adc` (`0xF1040000`/`0xF1041000`) static contract

Date: 2026-11-30. Offline static analysis of `cpapp-b.bin` and the captured `Backup.bin`
only. **No QEMU run, no camera, USB, SD or `/dev/mem` access was made for this
document.** All runtime numbers below are quoted from the preserved receipts of
[E9218](../evidence/9218-a6700-cp-unit-config-stream-and-init1-progress.md) and
[E9219](../evidence/9219-a6700-cp-device-decode-and-backup-placement.md); they were re-read
from the run directories, not re-run. Labels: **[O]** observed in bytes, disassembly,
decompilation or a recorded guest measurement; **[I]** inference from [O] facts; **[A]**
assumption (a chosen value, not derived); **[U]** unknown.

Inputs:

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | 2,351,065 B, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `artifacts/a6700-boot/run/fat/Backup.bin` (stock) | 2,351,065 B, SHA-256 `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` |
| Receipts read | `cp-run-040-dmmcfg-diag` (QEMU `cda4647a…`, `mmio-stop=off`), `cp-run-042-devwindows`, `cp-run-043-init1-running` |

Tools: shared headless Ghidra via plain HTTP on `127.0.0.1:8089`
(`program=/cp/cpapp-b.bin`, `ARM:LE:32:v7`, base `0x00108000`, **read-only**: no rename,
no reanalyse, no `disassemble_bytes` on Thumb), and capstone 5.0.7 from
`~/qemu-a6700-build/venv`. Ghidra address = file offset + `0x108000` = runtime VA
throughout. Local analysis scripts used here live in
`artifacts/a6700-boot/analysis/cp-stream-link/` (git-ignored): `dump.py` (VA hex/disasm),
`scan.py` (Thumb BL/BLX caller scan, movw/movt reference scan, raw word scan),
`classify.py` (MMIO read/write/poll classification for a page).

---

## 1. Two corrections to E9219 before the contract

Both are [O] from instruction bytes and change the simulator's address map.

1. **`pbl_adc` channel 1 is `0xF1041000`, not `0xF1050000`.** Every helper in the
   `0xBD8A76..0xBD8C22` cluster computes its address as `0xF1040000 + (ch << 12) + off`:
   `0xBD8A78: lsls r0,r0,#0xc` then `0xBD8A7E: movt r2,#0xf104` and
   `0xBD8A82: ldrh r3,[r2,r0]`. `ch = 1` therefore selects `0xF1041000`. The independent
   channel-1 diagnostic helpers confirm it with literal bases: `0x56E718: movw r2,#0x1048;
   0x56E722: movt r2,#0xf104` reads `0xF1041048` after calling the ch1 setter
   `0xBD8AAE(1,0)` at `0x56E714`, and `0x56EB88..0x56EB96` reads `0xF1041000` after
   `0xBD8B4C(1,1)` at `0x56EB84`. There is **no `0xF1050xxx` reference anywhere in the
   image** (`classify.py 0xF105` finds `0xF1054000`, `0xF1058000`, `0xF1058100`,
   `0xF1059004`, `0xF105C0DC` — different peripherals — and nothing in
   `0xF1050000..0xF1053FFF`). The machine's `cp-adc1` window at `0xF1050000`
   (`sony-a6700-cp.c:536`) is harmless but points at nothing the firmware uses; the real
   ch1 page `0xF1041000..0xF1041FFF` is currently the gap between `cp-adc0` (4 KiB) and
   the PBL timer at `0xF1042000`.
2. **The ADC start and the ADC status are different registers.** E9219 §2 listed
   `+0x04` as "bit 0 = start/busy; 0 = ready". The code writes `+0x04` bit 0 to start
   (`0xBD8B7E: orr r2,r2,#1`) and *reads* `+0x10` in the only getters
   (`0xBD8BA0: ldrh; and #1`, `0xBD8BB0: ldrh; ubfx #8,#1`). Whether `+0x10` is a
   hardware busy/done bit is **[U]** — the wait loop that follows a start does **not**
   poll it (§4.5). No status bit is invented here.

---

## 2. `0xF4800000`: the lane/PHY register page

### 2.1 What is in the 64 KiB window

The page holds at least three unrelated sub-devices. Only the first is the subject of
this document; the other two are recorded so nobody re-decodes them as part of the link:

| Sub-range | Referenced only from | Status |
| --- | --- | --- |
| `+0x4100..+0x4230` | `0x795A82..0x795F24` (setter library), `0x2713F0`/`0x271738` (dispatchers) | **the lane block, §2.2–2.8** |
| `+0x0304`, `+0x030C`, `+0x0340`, `+0x0403`, `+0x0800`, `+0x0808`, `+0x0904`, `+0x0908`, `+0x0A00` | `FUN_0097066C`, `0x38F79C` | separate serial/stream helper; `0x970848` is a plain getter (`ldr [0xF4800908]; and #1`), no loop [O] |
| `+0x8000..+0x82A0` | `0xA45D14`, `0xA45F6E`, `0xA46BD0`, `0xA5BC0A`, `0xA65F2C` | separate block, out of scope [O references only] |

There is **no `movw/movt` reference to `0xF4800000` itself**; every access uses a fixed
offset, so the page only needs to be as large as `0x82A0 + 4` for these three groups.
64 KiB of plain storage covers all of them.

### 2.2 The five sub-blocks

The setter library writes five sub-blocks at fixed offsets. Four of them
(`+0x4100`, `+0x4300`, `+0x4400`, `+0x4500`) have an **identical** register layout
(word RMW of bit fields plus a 16-bit half pair and an enable bit); `+0x4200` is a
different control block carrying three sub-channels of 32-bit values [O from the
instruction streams in §2.3].

Which sub-block is selected is decided in the field dispatcher `0x2713F0` by a
`tbb [pc, r6]` table at **`0x27157E`** whose eight bytes are `04 21 3a 53 6c 88 a4 00`,
giving targets `0x271586`, `0x2715C0`, `0x2715F2`, `0x271624`, `0x271656`, `0x27168E`,
`0x2716C6` [O]. Therefore:

| index `r6` | sub-block | first setter call |
| ---: | --- | --- |
| 0 | `+0x4300` | `0x27158C bl 0x795A82` |
| 1 | `+0x4400` | `0x2715C6 bl 0x795B36` |
| 2 | `+0x4500` | `0x2715F8 bl 0x795BEA` |
| 3 | `+0x4100` | `0x27162A bl 0x795E72` |
| 4 | `+0x4200` sub-channel A | `0x27165C bl 0x795C9E` |
| 5 | `+0x4200` sub-channel B | `0x271694 bl 0x795C9E` |
| 6 | `+0x4200` sub-channel C | `0x2716CC bl 0x795C9E` |

Any other value (including the `0xFF` that `FUN_00271990` can return) is rejected at
`0x271576: cmp r6,#6` / `0x271578: bhi` before the first write [O].

### 2.3 Register tables (exact setter addresses)

Lane blocks `+0x4100`, `+0x4300`, `+0x4400`, `+0x4500` — every access is a 4-byte
`ldr`/`bfi`(or `pkhbt`)/`str` read-modify-write; the written field is the only thing
defined:

| Offset | Field | `+0x4300` | `+0x4400` | `+0x4500` | `+0x4100` |
| --- | --- | --- | --- | --- | --- |
| `+0x0` | bit 12 | `0x795A82` | `0x795B36` | `0x795BEA` | `0x795E72` |
| `+0x0` | bit 8 | `0x795A94` | `0x795B48` | `0x795BFC` | `0x795E84` |
| `+0x0` | bit 4 | `0x795AA6` | `0x795B5A` | `0x795C0E` | `0x795E96` |
| `+0x0` | bit 0 | `0x795AB8` | `0x795B6C` | `0x795C20` | `0x795EA8` |
| `+0x4` | bit 12 | `0x795ACA` | `0x795B7E` | `0x795C32` | `0x795EBA` |
| `+0x4` | bit 8 | `0x795ADC` | `0x795B90` | `0x795C44` | `0x795ECC` |
| `+0x4` | bits 1:0 (2-bit) | `0x795AEE` | `0x795BA2` | `0x795C56` | `0x795EDE` |
| `+0x8` | bits 31:16 | `0x795B00` | `0x795BB4` | `0x795C68` | `0x795EF0` |
| `+0x8` | bits 15:0 | `0x795B12` | `0x795BC6` | `0x795C7A` | `0x795F02` |
| `+0xC` | bit 0 | `0x795B24` | `0x795BD8` | `0x795C8C` | `0x795F14` |

`+0x8` is written as two independent 16-bit halves: `0x795B00` is
`pkhbt r0,r2,r0,lsl #16` (low half = old, high half = argument) and `0x795B12` is
`pkhbt r0,r0,r2` (low half = argument, high half = old) [O].

The field dispatcher of §2.7 writes only a subset of these setters (bit 12 and bit 8 of
`+0x0`, bit 12 and bit 8 of `+0x4`, and the two `+0x8` halves); the remaining setters
(`+0x0` bit 4/bit 0, `+0x4` bits 1:0) are exercised by the reset pass of §2.4 and by
`0xB036A0`'s wrappers [O].

`+0x4200` control block:

| Offset | Field | Setter |
| --- | --- | --- |
| `+0x0` | bit 12 / bit 8 / bit 6 / bit 5 / bit 4 / bit 0 | `0x795C9E`, `0x795CB0`, `0x795CC2`, `0x795CD4`, `0x795CE6`, `0x795CF8` |
| `+0x4` | bit 14 / bit 13 / bit 12 | `0x795D0A`, `0x795D1C`, `0x795D2E` |
| `+0x4` | bit 8 | `0x795D40` |
| `+0x4` | bit 6 / bit 5 / bit 4 | `0x795D52`, `0x795D64`, `0x795D76` |
| `+0x4` | bit 2 | `0x795D88` |
| `+0x4` | bits 1:0 | `0x795D9A` |
| `+0x8`, `+0xC` | full word (sub-channel A) | `0x795DAC`, `0x795DB8` |
| `+0x10`, `+0x14` | full word (sub-channel B) | `0x795DC4`, `0x795DD0` |
| `+0x18`, `+0x1C` | full word (sub-channel C) | `0x795DDC`, `0x795DE8` |
| `+0x20` | bit 18 / bit 17 / bit 16 / bits 4:0 | `0x795DF4`, `0x795E06`, `0x795E18`, `0x795E2A` |
| `+0x24`, `+0x28`, `+0x2C` | full word | `0x795E3C`, `0x795E48`, `0x795E54` |
| `+0x30` | bit 0 | `0x795E60` |

The three `+0x4200` sub-channels each get one `+0x4` start bit (12/13/14), one `+0x4`
bit (4/5/6) and a 32-bit word pair (`+0x8/+0xC`, `+0x10/+0x14`, `+0x18/+0x1C`) from the
dispatcher's variant A/B/C blocks (§2.5) [O].

### 2.4 Reset values (`FUN_00271738`, VA `0x271738`)

This routine writes every lane block in one pass. It first builds an "instance enable"
mask from a seven-entry stack table `{1,3,4,0xFF,0xFF,0xFF,0xFF,0xFF}`: entries `0..3`
select bits for `r6`(→`+0x430C` bit0), `r5`(→`+0x440C`), `sb`(→`+0x450C`), `r8`(→`+0x410C`)
and entry `4..6` selects `r4` (→`+0x4230` bit0) (`0x2717B4..0x2717DC`) [O].

Values written by the reset:

| Block | `+0x0` | `+0x4` | `+0x8` | enable |
| --- | --- | --- | --- | --- |
| `+0x4300` | `0x1100` (bits 12, 8) | `0x1000` (bit 12) | `0` | `+0xC` bit0 = `r6` |
| `+0x4400` | `0x1100` | `0x1000` | `0` | `+0xC` bit0 = `r5` |
| `+0x4500` | `0x1100` | `0x1000` | `0` | `+0xC` bit0 = `sb` |
| `+0x4100` | `0x1101` (bits 12, 8, 0) | `0x1000` | `0` | `+0xC` bit0 = `r8` |
| `+0x4200` | `0x1001` (bits 12, 0; bit 8 = 0) | `0x7007` (bits 14, 13, 12, 2, 1, 0) | `+0x8..+0x1C` = `0`, `+0x20..+0x2C` = `0` | `+0x30` bit0 = `r4` |

The call sites in `0x271738` run `0x2717E6..0x271958` (one `bl` per setter); the five
enables are at `0x27181A` (`uxtb r6`→`0x795B24`), `0x271856` (`r5`→`0x795BD8`),
`0x271892` (`sb`→`0x795C8C`), `0x2718D0` (`r8`→`0x795F14`), `0x271980` (`r4`→`0x795E60`).
The values in the table above are the composition of those calls (each bit field is set
with `movs r0,#1` or `movs r0,#0` immediately before its `bl`) [O].

A second, independent "all lanes off" routine exists at `0x795F74`: it calls
`0x795B24`, `0x795BD8`, `0x795C8C`, `0x795E60` and tail-branches to `0x795F14`, all with
`r0 = 0` [O].

### 2.5 The field dispatcher (`FUN_002713F0`, VA `0x2713F0`)

Signature in practice: `FUN_002713F0(unit, field, a, b)`.

* `0x271400 bl 0x271990` → `r6` = lane index (§2.6).
* `0x2713FE mov r5,r1` → `field = arg2`; `0x27141C: cmp r5,#5` / `0x27141E: bhi.w
  0x2715B8` rejects field > 5 before any write [O].
* two 32-bit arguments are kept in `sb` (`0x2713FC`) and `r8` (`0x2713FA`).
* the two 7-entry constant tables are `0x271700 = {0xFFFF ×4, 0x3FFFF ×3}` (clamp) and
  `0x27171C = {0xDE8 ×4, 0x379 ×3}` (scale), loaded at `0x27140A`/`0x271410` [O].
* a `tbb [pc, r5]` at `0x27142A` (table at `0x27142E` = `03 27 4b a4 61 75`) selects one
  of six arithmetic modes: `0x271434` (f0), `0x27147C` (f1), `0x2714C4` (f2), `0x271576`
  (f3), `0x2714F0` (f4), `0x271518` (f5) [O].
* each mode multiplies the argument by 1000 (`0x271438: mov.w fp,#0x3e8`), divides by the
  scale through `0x623B38` → `0x623BB4` (a 64-bit divide; quotient in `r0:r1`), and clamps
  min/max against the table value [O for the instructions; [I] for "divide", since the
  helper's decompile only shows "call `0x623BB4` when the divisor is non-zero and return
  `-1` when it is zero"].
* the second `tbb` at `0x27157A` (table `0x27157E`, §2.2) then calls the five setters of
  the selected block [O].

Consequence for a simulator: the dispatcher only ever writes the field bits listed in
§2.3, and the value it writes is a function of two caller arguments, the lane index and
the field index. Nothing reads back.

### 2.6 The lane mapper (`FUN_00271990`, VA `0x271990`)

`FUN_00271990(unit)` is a `tbb [pc, r1]` (table `0x27199C` = `0e 04 0f 18 1d 22 27 2c`)
over eight presence bytes at `0x0170610C + 4*unit` [O]:

| unit | returns |
| --- | --- |
| 0 | `0` (target `0x2719B8` = `bx lr` with `r0 = 0`) |
| 1 | `3` if `[0x0170610C] != 0`, else `0` (`0x2719A4..0x2719B4`) |
| 2 | `4` if `[0x01706110] != 0`, else `0` (`0x2719BA..0x2719CA`) |
| 3..6 | `0xFF` if `[0x01706114/118/11C/120/124] != 0`, else `0` (`0x2719CC..0x271A04`) |
| ≥7 | `0xFF` (`0x2719B6`) |

So through this entry point only lane indexes 3 (`+0x4100`) and 4 (`+0x4200` sub-channel
A) are reachable, and only when the corresponding presence byte is set [O]. Why the
presence table is indexed that way, and what the presence bytes mean, is **[U]**; the
bytes are `.bss` (`0x0170610C` is past the image end `0x012182B8`) and no writer was
traced in this session.

### 2.7 Callers of the library (exact BL/BLX sites)

`scan.py callers` over the whole image gives exactly two caller functions:

`FUN_002713F0` (the field dispatcher, §2.5):

| site | target | argument `r0` |
| --- | --- | --- |
| `0x27158C` | `0x795A82` (`+0x4300` bit12) | 1 |
| `0x271592` | `0x795A94` (`+0x4300` bit8) | 1 |
| `0x271598` | `0x795ACA` (`+0x4304` bit12) | `fp` |
| `0x27159E` | `0x795ADC` (`+0x4304` bit8) | `r5` |
| `0x2715A4` | `0x795B00` (`+0x4308` high half) | `sl` |
| `0x2715B4` | `0x795B12` (`+0x4308` low half) | `r4` (tail `b.w`) |
| `0x2715C6/CC/D2/D8/DE/EE` | `0x795B36/48/7E/90/B4/C6` | `+0x4400` |
| `0x2715F8/FE/604/60A/610/620` | `0x795BEA/FC/C32/C44/C68/C7A` | `+0x4500` |
| `0x27162A/30/36/3C/42/52` | `0x795E72/84/BA/CC/F0/02` | `+0x4100` |
| `0x27165C/62/68/6E/74/7A/8A` | `0x795C9E/B0/D2E/D40/D76/DAC/DB8` | `+0x4200` A |
| `0x271694/9A/A0/A6/AC/B2/C2` | `0x795C9E/B0/D1C/D40/D64/DC4/DD0` | `+0x4200` B |
| `0x2716CC/D2/D8/DE/E4/EA/FA` | `0x795C9E/B0/D0A/D40/D52/DDC/DE8` | `+0x4200` C |

`FUN_00271738` (the reset, §2.4) is called from `0x4AB07A` and `0x4AB0D0`.

The public field wrappers at the end of the library are `0x795F26` (field 0),
`0x795F30` (field 2), `0x795F40` (field 4), `0x795F50` (field 1), `0x795F5A` (field 3),
`0x795F6A` (field 5) — each sets `r1` and tail-branches to `0x2713F0` [O]. Their callers
(`cp_image_index query callers`) are the module's clients:

| wrapper | callers |
| --- | --- |
| `0x795F26` | `0x31D450`, `0x31D4D8`, `0x3F2E80`, `0x8A5112`, `0x8A51D6`, `0x8A5374` |
| `0x795F30` | `0x31D484`, `0x31D56C`, `0x3F2AD0`, `0x3F2EA8`, `0x8A5348`, `0xAE9C36`, `0xAE9D54` |
| `0x795F40` | `0x31D2A4`, `0x31D302`, `0x31D4F6`, `0x31D57E`, `0x3F2ADC`, `0x3F2E94`, `0x8A5322` |
| `0x795F50` | `0x461890`, `0x4618DC`, `0x4619EE`, `0x461A88`, `0x461ACC`, `0xAE730E`, `0xAE7324` |
| `0x795F5A` | `0x31D51A`, `0x31D58C`, `0x3F2AC0`, `0xAE9CCA`, `0xAE9EAA`, `0xAEA1BC`, `0xAEA544` |
| `0x795F6A` | `0x31D49C`, `0x31D55A`, `0x3F2AE4`, `0x3F2EB4`, `0x4618A2`, `0x461A32`, `0x461A44` |
| `0x795F74` (all off) | `0xB03732` (`FUN_00B036A0`) |

### 2.8 Which boot step reaches it

Two different boot structures use this page, and only one of them is evidenced at
runtime.

1. **`USER_TSK_INIT1` (the CP app init stage 1).** The stream-link instance init `0x795804`
   is called from `0x1533B8`, inside `FUN_00153354` ("tsk_init begin" at `0x1535AC`), which
   runs a step-marked sequence (`0x1535BC(0x10/0x30/0x40/…/0x96)`, each printing
   `"tsk_init call 0x%04x"` from `0x1535F4` and then calling one subsystem init). `FUN_00153354` is registered at `0x00E91700` as
   `{0x00153355, 0xFFFFFFFC, 1, 0x0E, 0x00FD05C8, 0x00FD05D7}`, where the two string
   pointers are `"TOPPERS_KERNEL"` and `"USER_TSK_INIT1"` (neighbouring entries have the
   same shape, e.g. `0x00E916EC` = `{0x00628C89, 0xFFFFFFFC, 1, 0, …}`) [O]. This is the
   same INIT1 stage whose unit-config parse E9218 measured, and it is the path that
   produced the measured `0xF49300E4/E8/EC` and `0xF483/4/5 +0xF8/+0x100` writes in
   `cp-run-040` (`PC 0x7955DA`, `0x7955B8`, `0x7955C2`, `0x795660`, `0x795668`) — **note
   these are the `0xF483/4/5` channel block, not `0xF480`** [O measured].
2. **The `Init_MVS` task.** `FUN_004AAF3C` is a task entry registered at `0x00E8F8E4` in
   a 0x28-byte task-descriptor table (`{0x004AAF3D, 6, 0x2000, 0x02C48000, 0, 0, 3, 4}`,
   i.e. 8 KiB stack at `0x02C48000`). Its step labels are the strings `Init_TDL`,
   `Init_PRC`, `Init_APL`, `Init_DCVP`, `Init_MBL`, `Init_SPC`, `Init_MVS`,
   `Init_LensPre`, `Init_LIF`, `Init_CAIF` at `0xF99ED3..0xF99F29`, printed by
   `0x5F6DEC` immediately before each call [O]. It calls the `0xF480` reset at
   `0x4AB07A` (and `0x4AB0D0` on the other branch of `cmp sb,#1`) and the `0xF483/4/5`
   channel API at `0x4AB5CE`/`0x4AB5F4` (`0x795736` with slots `0` and `0x10`, callback
   `0x62ACA9`, handler `0x4CAB39`/`0x4D07E9`, next to the `"SYS_EVENT_START"` and
   `"Liro Start . IsPALMenu=%dus(PLA)"` strings at `0x4AB604`/`0x4AB614`) [O static].

   **No receipt shows the `Init_MVS` task running.** No `klog.strings.txt` under
   `artifacts/a6700-boot/` contains the `Init_MVS` string (or any `Init_*` step label),
   and no `0xF4804xxx` access appears in any run's `stderr.log`. So `0xF480` is [O]
   statically reachable and **unobserved at runtime** [U whether it is reached in the
   10 s window].

### 2.9 Read polls

`classify.py 0xF480` (every `movw/movt` pair building a `0xF480xxxx` address, then the
first memory operation and any test of the register) gives:

* every `0xF4804xxx`/`0xF48042xx` reference is inside `0x795A82..0x795F24` and is either
  the RMW `ldr` of a setter or the full-word `str` at `0x795DAC..0x795DE8`;
* **zero test/branch on any value loaded from `0xF4804xxx`.** The block is written and
  never read back for a decision.
* the only "load + test" in the page is the unrelated `0x970848` getter
  (`ldr [0xF4800908]; and #1; bx lr`), which is not a loop.

Therefore a plain-storage model of `0xF4804100..0xF4804230` cannot spin anything: no
read of those registers gates progress [O for the access set].

---

## 3. `0xF4830000`/`0xF4840000`/`0xF4850000` and `0xF4930000`

### 3.1 Instance table and API

The three instance bases are **not** built from immediates in the driver; they come from
a table in the image at **`0x00D4E3EC`** = `{0xF4830000, 0xF4840000, 0xF4850000,
0x0027469D, 0x00272A6D, 0x00274E61}`. The first three are the register pages; the last
three are Thumb callbacks (per-instance consumers, `0x27469C`, `0x272A6C`, `0x274E60`)
[O]. `0xF4830000` also appears once as an ARM literal at `0x0109F104` (see §3.4);
`0xF4840000` has no other real reference (the word at `0xE132D6` is a misaligned match
inside a table of `0x0000Fxxx` values, not an address) [O].

The channel object table is in `.bss` at `0x017059EC`: 24 slots, `slot>>3` = instance,
`1 << (slot & 7)` = channel mask, rejected when `slot > 0x17`
(`0x79573E: cmp.w ip,#0x17` / `0x795742: bhi`; object address arithmetic at
`0x795756..0x79576E`) [O]. Two object arrays are initialised by `FUN_00795804`:
`0x017059EC` with eight 0x24-byte slots per instance (loop `0x79587E..0x795898`,
`r6 += 0x24`, `r8 += 0x120`) through `0x795692`, and `0x01705D4C` with ten 0x20-byte
slots per instance (loop `0x79583C..0x79585C`, `r6 += 0x20`, `r8 += 0x140`) through
`0x795A0C`, followed by `0x795652(instance)` [O].

The MMIO helpers take `(instance, bit)` and index the table:

| VA | Operation on `0xF48x` instance | Size |
| --- | --- | --- |
| `0x7955DE` | read `+0xE0` | 4 |
| `0x7955F0` | `+0xC &= ~mask`, `+0x10 |= mask` | 4 |
| `0x795610` | write `+0x8` | 4 |
| `0x795620` | `+0xC |= mask`, `+0x10 &= ~mask` | 4 |
| `0x795642` | read `+0x4` | 4 |
| `0x795652` | write `+0x100 = 0`, `+0xF8 = 0x3FF` | 4 |
| `0x79566E` | read `+0xF4` | 4 |
| `0x795680` | write `+0xFC` | 4 |

`0x795652` is exactly the measured pair (`0xF48300F8 = 0x3FF`, `0xF4830100 = 0`,
`PC 0x795668`/`0x795660`) [O measured]. `0x7955F0`/`0x795620` are the same field in two
directions (clear+set vs set+clear of `+0xC`/`+0x10` with the same mask) [O].

### 3.2 `0xF4930000` is write-only

The complete set of `0xF493xxxx` accesses in the image is four instructions, all stores
(`movs`/`movt` pair scan over every Thumb halfword; four `movt #0xF493` sites, zero `ldr`):

| VA | Instruction | Register |
| --- | --- | --- |
| `0x7955B2`/`0x7955B4`/`0x7955B8` | `movs r1,#0xe4; movt r1,#0xf493; str r0,[r1]` | `+0xE4` |
| `0x7955BC`/`0x7955BE`/`0x7955C2` | `movs r1,#0xe8; movt r1,#0xf493; str r0,[r1]` | `+0xE8` |
| `0x7955C6`/`0x7955CA`/`0x7955CE` | `movs r0,#0xec; movs r1,#1; movt r0,#0xf493; str r1,[r0]` | `+0xEC = 1` |
| `0x7955D2`/`0x7955D6`/`0x7955DA` | `movs r0,#0xec; movs r1,#0; movt r0,#0xf493; str r1,[r0]` | `+0xEC = 0` |

There is also **no literal-pool word** `0xF49300E4/E8/EC` anywhere in the image, so no
indirect read path exists either [O]. The measured values are `+0xE4 = 0`, `+0xE8 =
0x17`, `+0xEC = 0` in that order (`PC 0x7955B8`, `0x7955C2`, `0x7955DA`) [O measured];
`0xE8 = 0x17` (23) is the highest channel slot passed to `0x7955BC` at `0x79582C` [O
static]. E9219's "write-only global cells" is therefore confirmed, and nothing in the
image can observe these values.

### 3.3 What the init sequence does with them

`FUN_00795804` (the `USER_TSK_INIT1` step): `0x79580C..0x79581A` enable modules `0x66/0x67/0x68`
through `0x51EF4C` (the `0xF5400000` clock switch table, E9219 §2.1), `0x79581E` calls
`0x7955D2` (`+0xEC = 0`), `0x795826` calls `0x7955B2(0)` (`+0xE4 = 0`), `0x79582C` calls
`0x7955BC(0x17)` (`+0xE8 = 0x17`), then loops the two object arrays and finishes with
`0x7958B4: b.w 0x7955C6` (`+0xEC = 1`) [O]. So `+0xEC` is cleared before and set after
the instance/channel setup; `+0xE4` and `+0xE8` are written once.

### 3.4 A second, earlier programming path (ARM)

`FUN_0109EEF8` is ARM code (not Thumb) that loads `0xF4830000` from the literal at
`0x0109F104` and writes, from a caller descriptor, the 32-bit values at
`+0x04` (`0x109EFC0`), `+0x08` (`0x109EFD8`), `+0x24` (`0x109EF30`), `+0x30`
(`0x109EF40`, `0x109EF84`), `+0x34` (`0x109EF9C`), `+0x38` (`0x109EFA8`), `+0x40`
(`0x109EFE0`) and `+0x300` (`0x109F07C`) [O]. This is the only code that writes
`0xF4830000` registers *before* the object table exists, and it proves the instance
register block extends to at least `+0x304` (the 4 KiB page is sufficient). Which boot
step calls `0x109EEF8` was not traced in this session [U].

Note the field overlap: `+0x04` is written here as a composed configuration word, while
`0x795642` reads `+0x04` and `0x795736`'s callers treat the result as a bitmap. Both are
[O]; whether the same 32-bit register carries a configuration field and a status bitmap
is **[U]**, and no status bit is asserted by this document.

### 3.5 Relation to `0xF480`

The two pages are two layers of the same module, not two clients of each other:

* `0xF480` = per-lane field programming (four lane blocks + one control block), reached
  only through `0x2713F0`/`0x271738` and its wrappers (§2.7).
* `0xF483/4/5` = per-instance channel/bitmap block, reached through
  `0x7955DE..0x795736`, with per-slot software objects in `.bss`.
* the same task (`FUN_004AAF3C`, `Init_MVS`) calls **both** (`0x4AB07A` → `0x271738`,
  `0x4AB5CE` → `0x795736`), and the per-instance callbacks in the `0xF483` table
  (`0x27469C`, `0x272A6C`, `0x274E60`) live in the same `0x270E00..0x275000` code range as
  the `0xF480` dispatcher [O].
* `0xF493` is the shared global control page for the three instances; it has no reader
  (§3.2) [O].

Naming the four lanes `HS0..HS3` is **[I]**: the strings `HS0_Drv S`..`HS3_Drv S` /
`HS0_Drv E`..`HS3_Drv E` exist at `0x4D2BC0..0x4D2C58` and are used by `FUN_004D2760`,
which also calls `0x795736` (`0x4D29B8`, `0x4D29EE`, `0x4D2A24`), but no instruction ties
`HSn` to offset `0x4100/4300/4400/4500` or to lane index `n`.

---

## 4. `pbl_adc`: `0xF1040000` (ch0) and `0xF1041000` (ch1)

### 4.1 Addressing and channel validation

Every helper computes `0xF1040000 + (ch << 12) + off` with 16-bit accesses. Channel
validation is at `0x571AFC: cmp r4,#1` / `0x571AFE: bls` inside `FUN_00571AEC`, which
returns `r6 = -8` (`0x571B00: mvn r6,#8`) for `ch > 1`; `FUN_0057255C(2)` therefore never
touches hardware [O]. So the block is two 4 KiB pages, **`0xF1040000` and
`0xF1041000`**, each with the same 16-bit register map.

### 4.2 The 16-bit register map (exact helpers)

All helpers are Thumb leaf functions taking `r0 = ch` (and `r1 = value/index`), and every
one is a 16-bit `ldrh`/`strh` read-modify-write or read. After each RMW the setter reads
the same halfword back, masks the field and stores it to the global shadow
**`0x019CC64C`** (`movw r1,#0xc64c; movt r1,#0x19c`) — i.e. the firmware itself mirrors
the read-back value, which plain storage satisfies exactly [O].

| Register | Field | Helper (VA) | Direction |
| --- | --- | --- | --- |
| `+0x00` | full halfword | `0xBD8B4C` | write |
| `+0x00` | write 0 | `0xBD8B64` | write |
| `+0x04` | bit 0 | `0xBD8B7E` | RMW (`orr #1`) |
| `+0x08` | bits 1:0 | `0xBD8A76` | RMW (`bic #3` / `orr`) |
| `+0x08` | bits 1:0 | `0xBD8A9E` | read |
| `+0x0C` | bit 0 | `0xBD8BD0` | read |
| `+0x0C` | bit 4 | `0xBD8BE0` | RMW (`orr #0x10`) |
| `+0x0C` | bit 8 | `0xBD8B26` | RMW |
| `+0x10` | bit 0 | `0xBD8BA0` | read |
| `+0x10` | bit 8 | `0xBD8BB0` | read |
| `+0x14 + 4*idx` | halfword array | `0xBD8BC0` | read |
| `+0x44` | bit 0 | `0xBD8C02` | RMW |
| `+0x48` | bits 2:0 | `0xBD8AAE` | RMW |
| `+0x4C` | bits 3:0 | `0xBD8AD6` | RMW |
| `+0x50` | bits 2:0 | `0xBD8AFE` | RMW |

Each helper loads its offset into the base register before the access (`0xBD8A76:
movs r2,#8`, `0xBD8AAE: movs r2,#0x48`, `0xBD8AD6: movs r2,#0x4C`, `0xBD8AFE: movs
r2,#0x50`, `0xBD8B26: movs r2,#0x0C`, `0xBD8B4C: movs r2,#0`, `0xBD8B7E: movs r1,#4`,
`0xBD8BA0/0xBD8BB0: movs r1,#0x10`, `0xBD8BC0: movs r1,#0x14`, `0xBD8BD0/0xBD8BE0:
movs r1,#0x0C`, `0xBD8C02: movs r2,#0x44`), and the page base is `movt r2,#0xf104` with
`ch << 12` added [O].

### 4.3 The init sequence (`FUN_00571AEC`)

Per channel, in order (addresses of the `bl` sites, then the register effect):

| Site | Call | Effect |
| --- | --- | --- |
| `0x571AF8` | `0x571D10(ch)` | per-channel lock (`0xE7ECE0[ch]` id → `0x557028`) |
| `0x571B30` | `0x571D8C(ch)` | release/reset companion (`0x557294`) |
| `0x571B3C` / `0x571B48` | `0xBD2FA0(0x40)` (ch0) / `0xBD2FA0(0x41)` (ch1) | OS/clock resource check; nonzero skips the next two calls |
| `0x571B50` | `0xBD30B6(0x40/0x41)` | companion check; on success `0x571B62 bl 0xBD1726(&struct)` |
| `0x571B78/B7C` | — | `[0x019CC650 + ch*4] = 0xE7ECE8[ch]` (handler `0xBD8ED8`/`0xBD8EE6`) |
| `0x571B84` | `0xBD8AAE(ch,0)` | `+0x48` bits 2:0 = 0 |
| `0x571B8C` | `0xBD8AD6(ch,1)` | `+0x4C` bits 3:0 = 1 |
| `0x571B98` | `0x5D8C0C(INT_NO_ADCch)` | `ena_int`; logs `ena_int(INT_NO_ADC%d)=%d` on failure |
| `0x571BAC` | `0xBD8C02(ch,1)` | `+0x44` bit 0 = 1 |
| `0x571BB2` | `0xBD8BE0(ch)` | `+0x0C` bit 4 = 1 |
| `0x571BBA` | `0xBD8B26(ch,1)` | `+0x0C` bit 8 = 1 |
| `0x571BC2` | `0xBD8AFE(ch,2)` | `+0x50` bits 2:0 = 2 |
| `0x571BCA` | `0xBD8B4C(ch,1)` | `+0x00` = 1 |
| `0x571BD2` | `0xBD8A76(ch,1)` | `+0x08` bits 1:0 = 1 |
| `0x571BE0` | — | `[0x01A68C22 + ch] = 0` (completion flag cleared) |
| `0x571BE2` | `0xBD8B7E(ch)` | `+0x04` bit 0 = 1 (**start**) |
| `0x571BE6` | `0xBD16E0` | read 64-bit timer stamp |

The measured `cp-run-040` first-touch list matches this table exactly, in this order, with
no `0xF1041xxx` entry: `+0x48`(read), `+0x4C`(read), `+0x44`(read), `+0x0C`(read),
`+0x50`(read), `+0x00`(write `1`), `+0x08`(read), `+0x04`(read), PCs
`0xBD8ABA/0xBD8AE2/0xBD8C0A/0xBD8BE8/0xBD8B0A/0xBD8B54/0xBD8A82/0xBD8B86` [O measured].
The machine prints one `UNMAPPED` line per address (`cp_first_seen` in
`sony-a6700-cp.c:112` deduplicates by address only), so the second `+0x0C` access
(`0xBD8B26` at `0x571BBA`) and all later repeats are absent from the list by
construction — the list is a first-touch order, not a count.
The last line of the run's `stderr.log` is the `+0x04` start write, i.e. the run's log ends
where the wait loop of §4.5 begins.

### 4.4 Channel enable comes from BK4 group `0x72`

`FUN_00BD8FB8` (the ADC module init, called as init step `0x94` from `0x1533FE`) reads
four 1-byte BK4 entries and stores them [O]:

| ID | Global | Captured value (block 0 = block 1) |
| --- | --- | --- |
| `0x00720004` | `0x019CC668` (`= byte != 0`) | item 4 = `0x01` |
| `0x00720005` | `0x011A7AF8` | item 5 = `0x02` |
| `0x00720006` | `0x019CC658` (**ch0 enable**) | item 6 = `0x01` |
| `0x00720007` | `0x019CC65C` (**ch1 enable**) | item 7 = `0x01` |

The ids are built as `movs r4,#4; movt r4,#0x72` at `0xBD900E`/`0xBD901C` and used as
`r4+0..r4+3` at `0xBD9058`, `0xBD907A`, `0xBD9092`, `0xBD90BA`; the channel calls are
`0xBD90E2` (`FUN_0057255C(0)` if `[0x019CC658] == 1`) and `0xBD90EE`
(`FUN_0057255C(1)` if `[0x019CC65C] == 1`) [O]. Group `0x72` in the captured volume has
10 items (directory entry at file `0x3AC`: `0a 00 ca 3c 00 00`), and items 4..9 are
type-1 records at file `0x55DB8..0x55DBD` with values `01 02 01 01 01 01` in both blocks
[O computed from the captured file]. So **the static prediction is that both channels are
initialised**; the measured run shows only ch0 (§4.6).

### 4.5 Completion, interrupt numbers, timeout

The wait loop after the start write (`0x571BEC..0x571C4A`) is explicit [O]:

```
0x571BEC ldrb  r0,[0x01A68C22 + ch]     ; completion flag in RAM
0x571BF0 cmp   r0,#1
0x571BF2 beq   0x571C64                 ; done
0x571C08 bl    0xBD16E0                 ; 64-bit microsecond stamp
0x571C0C subs  r2,r0,sb ; sbc r3,r1,fp  ; elapsed = now - start
0x571C14 subs.w r0,r2,#0x3e8 ; sbcs r0,r3,#0
0x571C1C bhs   0x571C4C                 ; elapsed >= 999 -> timeout
0x571C1E..0x571C38                       ; 1-tick sleep, osal id 0x910041
0x571C3C ldrb  r0,[0x01A68C22 + ch]
0x571C46 cmp   r0,#1
0x571C48 bne   0x571C08                 ; loop
```

* **Completion is a RAM byte, not an MMIO bit**: `0x01A68C22 + ch` (`.bss`; the array
  base `0x01A68C20` is also the "open" flag set at `0x571B2A`, and cleared at `0x571C86`
  only on the error path).
  The only static *setters* of the completion byte are the per-channel callbacks
  `0xBD8ED8` (ch0) and `0xBD8EE6` (ch1) — `movw r0,#0x8c22; movt r0,#0x1a6; strb r1,[r0]`
  / `strb r1,[r0,#1]`; the init clears it at `0x571BDE: strb r5,[r6,r4]` (`r5 = 0`,
  `r6 = 0x01A68C22`). The callbacks are the entries of the table `0x00E7ECE8` copied to
  `0x019CC650` in `0x571B78` [O].
* **Interrupt numbers** are the OS-level ids `INT_NO_ADC0 = 0x1C4` (452) and
  `INT_NO_ADC1 = 0x1C5` (453) from the two-word table at **`0x571C90`**, enabled through
  `0x5D8C0C` at `0x571B98` and disabled through `0x5D8B90` at `0x571C66`; failure logs
  `"[ADC_DEBUG]: ena_int(INT_NO_ADC%d)=%d"` (`0x571C98`) / `dis_int(...)` (`0x571CE8`)
  [O]. The hardware GIC INTID behind OS id 452/453 is **[U]** for cpapp; the sibling
  `av-cam` analysis of the same IP block reports INTID 264/265 (SPI 232/233) [I, other
  image, not verified here].
* **Timeout** is 999 units of the `0xBD16E0` stamp, logged as
  `"[ADC_DEBUG]: [ADC%d] timeout:%llu[us]"` (`0x571CC0`) with return `-6`
  (`0x571C54: mvn r5,#6`). The string states microseconds, so the bound is 999 µs, not
  999 ms [O for the constant and string; [I] for the unit].

### 4.6 Channel 1: static prediction vs measurement

* Static: `[0x019CC65C]` comes from BK4 item `0x00720007`, which is `0x01` in both blocks
  of the captured volume, so `0xBD90EE` should call `FUN_0057255C(1)` → `FUN_00571AEC(1)`
  → 16-bit accesses at `0xF1041xxx` [O].
* Measured: **no run contains a single `0xF1041xxx` or `0xF105xxxx` access**
  (`grep -a -l 'f1050'` and `grep -a -l 'f1041'` over the 61
  `artifacts/a6700-boot/cp-run-*/stderr.log` files return no file; `cp-run-040`'s last
  device line is the ch0 start write at `0xBD8B7E`) [O].
* The consistent explanation is that the ch0 wait loop of §4.5 never returned in that
  run: the log ends at the start write, the next code is the 999 µs / 1-tick loop, and
  the timeout log string never appears in any `klog` [O for the log, [I] for the cause].
  Whether the 1-tick sleep (`0x558F38`, id `0x910041`) returns under the current CP timer
  model is therefore the next thing to measure, not the ch1 gate.

The ch1 page is therefore **statically required and never yet touched**: `0xF1041000` is
the address the code will use, and it is currently unmapped (4 KiB gap between `cp-adc0`
and the timer at `0xF1042000`).

---

## 5. Interrupt, DMA and AP-link dependencies

| Question | Answer | Grade |
| --- | --- | --- |
| Interrupt IDs used by these blocks | ADC: OS ids `0x1C4`/`0x1C5` via `ena_int`/`dis_int` (`0x5D8C0C`/`0x5D8B90`), plus the `0x40`/`0x41` resource ids checked at `0x571B3C`/`0x571B48`. Stream link: `0x26/0x28/0x2A` at `0x79585E/64/6A` and `0x25/0x27/0x29` at `0x79589A/A0/A6` (two per instance, enabled after the object loops). `0xF480` lane block: no `ena_int` call in `0x2713F0`/`0x271738` at all. | [O] for the OS ids, [U] for their GIC INTIDs |
| DMA descriptor rings | None found. Every `0xF4804xxx`, `0xF483/4/5` and `0xF493` access is a bitmap/status/config word; address and length values go into the `.bss` objects (`0x017059EC`, 8×0x24 per instance; `0x01705D4C`, 10×0x20 per instance) through `0x795692`/`0x795698`/`0x795A0C`, never into a descriptor-shaped register pair. | [O] for the access set, [I] for "no ring" |
| AP-link dependency | None in these paths. No `0x61xxxx` pcie-if queue id and no UIPC message id appears in `0x2713F0`/`0x271738`/`0x7955DE..0x795736`/`0xBD8A76..0xBD8C22`; the client registration is local (callbacks `0x62ACA9`, `0x4CAB39`, `0x4D07E9`, `0x572419`, handler tables in the image). | [O] for these functions, [U] outside them |

The `0xF480` lane block therefore needs **no interrupt** and **no DMA** to satisfy the
firmware's own use of it: it is a write-only configuration page plus one reset pass.

---

## 6. Minimal testable contract for plain storage

The following is the smallest model that survives every access listed above. It contains
no invented behaviour: every entry is either an access the code performs or a reset value
the code itself writes.

### 6.1 `0xF4800000`, 64 KiB, plain read/write storage (`[A]`)

* Word-addressable at every offset; no side effects, no busy bits, no self-clearing.
* Reset (what `0x271738` would write) is irrelevant at boot because `.bss`/DRAM starts at
  0 and the block is only written; the only value the firmware *depends* on is the one it
  wrote itself in the same call.
* Fields that must exist for the writes to land correctly (the setters are RMW, so a
  store of the full word is enough): `+0x4100/+0x4300/+0x4400/+0x4500` at `+0x0`, `+0x4`,
  `+0x8`, `+0xC`; `+0x4200` at `+0x0..+0x30`.
* Acceptance: after the `Init_MVS` reset pass, `0x4300/4400/4500/+0x0 == 0x1100`,
  `+0x4 == 0x1000`, `+0x8 == 0`, `+0xC` bit0 as selected; `0x4100/+0x0 == 0x1101`;
  `0x4200/+0x0 == 0x1001`, `0x4200/+0x4 == 0x7007`, `0x4200/+0x8..+0x2C == 0`.

### 6.2 `0xF1040000` and `0xF1041000`, 4 KiB each, 16-bit-safe storage (`[A]`)

* Must allow 2-byte reads and writes at `+0x00..+0x50` (the code uses `ldrh`/`strh`
  exclusively; a model that only accepts word accesses breaks).
* No value is hardware-generated: the start bit `+0x04` bit0 is written by the code, the
  getters `+0x10` bit0/bit8 and the `+0x14` array are only ever read by paths that do not
  gate the init sequence (the wait uses the RAM flag, §4.5).
* Acceptance with the captured `Backup-mapB.bin`: with `0xF1041000` mapped, `FUN_00571AEC`
  reaches its timeout (999 µs) and returns `-6` for ch0, then `0xF1041xxx` accesses
  appear when ch1 is initialised. If ch1 accesses appear *without* the timeout log, the
  completion flag was set by something else and that writer must be identified.

### 6.3 `0xF4830000`, `0xF4840000`, `0xF4850000`, 4 KiB each, plain storage (`[A]`)

* Word-addressable at `+0x00..+0x304`. The measured init writes `+0xF8 = 0x3FF` and
  `+0x100 = 0` per instance and reads nothing; the ARM path writes `+0x04/+0x08/+0x24/
  +0x30/+0x34/+0x38/+0x40/+0x300` on instance 0.
* The bitmap registers `+0x04`, `+0x0C`, `+0x10`, `+0xE0`, `+0xF4`, `+0xFC` must be
  byte-preserving storage: the code read-modify-writes them, and a "set on write, read as
  written" model reproduces the software bitmap exactly. No hardware may set a bit.
* Acceptance: `[0xF48300F8]=0x3FF`, `[0xF4830100]=0`, same for `0xF484`/`0xF485`; no
  access outside the written offsets.

### 6.4 `0xF4930000`, 4 KiB, write-only storage (`[A]`)

* Store `+0xE4`, `+0xE8`, `+0xEC`; reads may return the last written value or 0 — the
  image has no read of this page, so the choice cannot change behaviour.
* Acceptance: `[0xF49300E8] = 0x17`, `[0xF49300E4] = 0`, `[0xF49300EC]` follows the
  `0x7955D2` (0) → `0x7955C6` (1) order.

### 6.5 What the contract must **not** claim

* It must not model ADC conversion completion, stream-link transfers, clock gating or
  reset sequencing. Those are not observed and the code does not test them.
* It must not move the ADC ch1 window to `0xF1050000`. The correct page is
  `0xF1041000`; a simulator may keep a `0xF1050000` window only as an unused no-op.
* It must not implement `0xF493` reads as a status source.

---

## 7. Next probes (in order)

1. **Map `0xF1041000` (4 KiB) instead of / in addition to `0xF1050000`, and re-run the
   E9218 constructed input observer-free** (`a6700_run`, no gdb). Expected: ch0 init
   reaches the 999 µs timeout and logs it, then ch1 init writes `0xF1041xxx`; if the run
   still ends at `0xBD8B7E`, the boundary is the 1-tick sleep `0x558F38` (id `0x910041`)
   inside the wait loop, not the ADC gate.
2. **Dump `0x019CC650..0x019CC668` and `0x01A68C20..0x01A68C23` at end of run** (a
   `--dump-mem 0x19cc650:24:adc-state` plus `0x1a68c20:4:adc-flags`). This confirms the
   four BK4 gate bytes, the two handler pointers and which channel's "open" and
   "complete" flags are set, and it is the cheapest way to settle §4.6.
3. **Add a `0xF4804xxx` access trace** only if the `Init_MVS` task can be shown to run.
   The check is the `Init_MVS` label print at `0x4AB06E..0x4AB076` (string `0xF99F0A`) in
   a klog with a larger ring, or a `--dump-mem` of `[0x02C48000]` stack use. Until then
   the `0xF480` contract stays static-only [U].
4. **Decompile `FUN_0097066C` and the `0xF4808000` clients** only if they become
   reachable; they are separate sub-blocks (§2.1) and do not belong to this contract.

---

## 8. Receipts (exact commands used for this document)

```sh
# disassembly of the accessor library, dispatchers and ADC helpers
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0x795A82 0x4A2 thumb
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0x2713F0 0x120 thumb
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0x271738 0x268 thumb
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0xBD8A76 0x1E0 thumb
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0x571AEC 0x220 thumb
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/dump.py \
    dis 0x795804 0x100 thumb
# caller scans (BL/BLX) and literal scans
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/scan.py \
    callers 0x795A82 0x795B36 0x795F26 0x2713F0 0x271738 0x57255C 0x571AEC
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/scan.py \
    word 0x004AAF3D
# MMIO read/write/poll classification
~/qemu-a6700-build/venv/bin/python artifacts/a6700-boot/analysis/cp-stream-link/classify.py \
    0xF480 0xF483 0xF484 0xF485 0xF493 0xF104 0xF105
# exhaustive movt #0xF493 scan (four sites, all str) — see §3.2 method
# Ghidra, read-only, plain HTTP on the shared server
curl -s 'http://127.0.0.1:8089/get_functions?program=/cp/cpapp-b.bin&address=0x00BD8FB8&fields=decompiled_code'
curl -s 'http://127.0.0.1:8089/get_functions?program=/cp/cpapp-b.bin&address=0x00BCCCD0&fields=decompiled_code'
curl -s 'http://127.0.0.1:8089/get_xrefs_to?program=/cp/cpapp-b.bin&address=0x571C98'
# BK4 group 0x72 decode over the captured volume (BK4 directory walk of §4.4)
~/qemu-a6700-build/venv/bin/python - <<'PY'
b = open('artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin', 'rb').read()
u16 = lambda o: int.from_bytes(b[o:o+2], 'little')
u32 = lambda o: int.from_bytes(b[o:o+4], 'little')
for base in (0, 0xE4000):
    count, dirb, recb = u32(base+0x10), base+0x100, base+0x100+u32(base+0x10)*6
    n, first = u16(dirb+0x72*6), u32(dirb+0x72*6+2)
    print(hex(base), 'group 0x72 n=%d first=%d' % (n, first))
    for item in range(n):
        w = u32(recb+(item+first)*6+2)
        if w == 0xFFFFFFFF:
            print(' item %d sentinel' % item); continue
        t, off = w >> 24, w & 0xFFFFFF
        print(' item %d type=%d payload=%s' % (item, t, b[base+off:base+off+t].hex(' ')))
PY
```

Working files (git-ignored): `artifacts/a6700-boot/analysis/cp-stream-link/`
`dump.py`, `scan.py`, `classify.py`.

---

## 9. Open issues

1. **`0xF480` is statically reachable and never observed.** The only caller of its reset
   and field API is the `Init_MVS` task (`FUN_004AAF3C`, table entry `0xE8F8E4`); no
   receipt shows that task's log lines. Which boot step starts it, and whether it runs
   inside the 10 s window, is [U].
2. **The lane mapper's presence table (`0x0170610C`, 8 bytes encoded by `0x27199C`) has no
   traced writer**, and it limits the reachable lanes to index 3 (`+0x4100`) and 4
   (`+0x4200` A) for the field dispatcher [U].
3. **`+0x04` of `0xF483` is both written as configuration (ARM `0x109EFC0`) and read as a
   bitmap (`0x795642`)**; whether the register is split into a config half and a status
   bitmap is [U]. No status bit is asserted here.
4. **ADC ch1**: static gates say both channels initialise; no run shows a `0xF1041xxx`
   access. The evidence points at the ch0 wait loop / 1-tick sleep, not at the gate, but
   that is [I] until probe 7.1/7.2.
5. **`INT_NO_ADC0/1 = 0x1C4/0x1C5` and link interrupts `0x25..0x2A`** are OS-level ids;
   their GIC INTIDs are [U] for cpapp. The a6400 `av-cam` INTID 264/265 result must not be
   copied into the a6700 CP contract without a receipt.
6. **`FUN_0109EEF8` (ARM, direct `0xF4830000` programming)** was decoded but its caller and
   boot step were not traced [U]; it is the only evidence that the instance block extends
   to `+0x300`.
7. **Resolved:** the machine's `cp-adc1` was moved from `0xF1050000` to the firmware
   page `0xF1041000` (E9224; `sony-a6700-cp.c`). The old address is no longer mapped.
