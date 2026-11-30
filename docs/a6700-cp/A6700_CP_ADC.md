# ILCE-6700 CP `pbl_adc`: instructions, wait contract and what the machine models

Date: 2026-11-30. Static decode of `cpapp-b.bin` (SHA-256 `61b7fe5c…`) plus the
offline `sony-a6700-cp` measurements of [E9224](../evidence/9224-a6700-cp-adc-wait.md)
and [E9221](../evidence/9221-a6700-cp-init2-boot-stage.md). Addresses are runtime VAs
(Ghidra address = VA, image base `0x00108000`). Labels: **[O]** observed in bytes,
disassembly or a recorded measurement; **[I]** inference; **[A]** assumption; **[U]**
unknown.

Companion documents: [A6700_CP_STREAM_LINK.md](A6700_CP_STREAM_LINK.md) §4 (register
map), [A6700_CP_WAIT_MAP.md](A6700_CP_WAIT_MAP.md) (wait taxonomy). This page is the
instruction-level contract of the wait and the machine's role in it.

## 1. Entry points

| Address | Role |
| --- | --- |
| `0x00BD8FB8` | `USER_TSK_INIT2` entry `0x94` handler (`pbl_adc` init) |
| `0x00BD8C5C` | stat/signal of the two per-channel exclusive sems (`0x00E7ECE0`) |
| `0x00558884` | `osal_reg_sync_msg_queue_cb(id, &out, handler, ctx)` |
| `0x0057255C` | `pbl_adc_set_ch(ch)`: open + clock/trigger/repeat/IRQ/func/mode |
| `0x00571AEC` | `pbl_adc_open(ch)`: registers, start bit, completion wait |
| `0x005571D10` / `0x571D8C` | take / give the per-channel exclusive sem |
| `0x00558F38` | `osal_snd_sync_direct(id, msg)` |
| `0x00BD1930` | sync handler for queue `0x00910041`: `[msg+0x10]` op 0 = relative delay |
| `0x00BD109E` / `0x00BD1726` | relative / absolute delay bodies (pbl-timer list) |
| `0x00BD9C38` | PL330/DMA330 channel init, called from the `0x94` handler tail |

## 2. The init handler `0x00BD8FB8`

In order [O]:

1. `0xBD8FC4 bl 0xBD8C5C` — for each id in `0x00E7ECE0` (`{0x007201DE, 0x007204C4}`):
   `osal_stat_sem`, and `osal_sig_sem` if the reported count is 1. These are the
   per-channel exclusive semaphores, not an open.
2. `memset(0x016AE488, 0xff, 0x30)` — the 12-sample buffer.
3. Same stat/signal for `0x00720205` / `0x00720206`.
4. `osal_reg_sync_msg_queue_cb(0x00720018, &0x019CC660, 0xBD90FB)`.
5. `osal_reg_sync_msg_queue_cb(0x90720835, &0x019CC664, 0x572419)`.
6. Four BK4 reads `0xBCCC92(0x00720004..0x00720007)` → `0x019CC668`,
   `0x011A7AF8`, `0x019CC658` (ch0 enable), `0x019CC65C` (ch1 enable).
7. `0xBD90E2 bl 0x0057255C(0)` if `[0x019CC658] == 1`.
8. `0xBD90EE bl 0x0057255C(1)` if `[0x019CC65C] == 1`.
9. `0xBD90F2 bl 0x56E2EC` — registers the name `"adc"` (`0x0056E2FC`) with the
   callback `0x011A75EC` in the table counted by `0x016E5C34`; the function then
   returns (`0xBD90F6 add sp,#0x18 ; pop {r4,r5,r7,pc}`).
10. The next `tsk_init` entry `0x0096` calls `0x00572E18(5)`, whose first statement
    `0x572E1C bl 0xBD9C38` is the DMA330 channel initialiser; that function reads
    `0xF1056000 + ch<<12` and is the first unmapped access of the boot [O].

## 3. `pbl_adc_set_ch(ch)` = `0x0057255C`

```
0x572562 bl 0x571aec                ; open; nonzero -> error path
0x57256a cbz r2 -> 0x5725f6         ; error: clear 0x019CC658/0x019CC65C
0x57256e FUN_00571FDC(ch,&0x011A7AF8)   ; clock control, busy poll on 0xF1040010 bit0
0x57258e FUN_00571E7C(ch,1)             ; trigger
0x5725a4 FUN_0057209C(ch,1)             ; repeat
0x5725b6 FUN_005D8C0C(INT_NO_ADCch)     ; ena_int(452/453)
0x5725d4 FUN_00571EF4(0,0xfff,0xBD8F3F) ; set_func (sample callback)
0x5725e6 FUN_00571E04(ch,1|2)           ; set_mode
```

Each `set_*` helper takes and releases the channel's exclusive semaphore around its
16-bit register writes; none of them blocks for longer than a bounded busy poll
(E9219 §4.5, [O]).

## 4. The wait loop inside `pbl_adc_open(ch)` = `0x00571AEC`

Registers are programmed in this order [O] (see A6700_CP_STREAM_LINK §4.2/4.3):
`+0x48 = 0`, `+0x4C = 1`, `ena_int`, `+0x44 bit0 = 1`, `+0x0C bit4 = 1`,
`+0x0C bit8 = 1`, `+0x50 = 2`, `+0x00 = 1`, `+0x08 = 1`, completion byte cleared,
`+0x04 bit0 = 1` (start), CNTPCT stamp.

```
0x571bec  ldrb  r0,[0x01a68c22+ch]      ; completion byte (only the ADC ISR sets it)
0x571bf0  cmp   r0,#1
0x571bf2  beq   0x571c64                ; done
0x571bf4  ...                           ; build the delay request (table below)
0x571c08  bl    0xbd16e0                ; CNTPCT >> 1  (microseconds)
0x571c0c  subs.w r2,r0,sb ; sbc.w r3,r1,fp
0x571c14  subs.w r0,r2,#0x3e8 ; sbcs r0,r3,#0
0x571c1c  bhs   0x571c4c                ; elapsed >= 999 -> timeout
0x571c38  bl    0x558f38                ; osal_snd_sync_direct(0x00910041, req)
0x571c3c  ldrb  r0,[0x01a68c22+ch]
0x571c46  cmp   r0,#1
0x571c48  bne   0x571c08                ; loop
0x571c4c  ...                           ; timeout: log, r5 = -6
0x571c64  ... 0x5d8b90                  ; dis_int(452/453)
0x571c7c  FUN_00BD8C02(ch,0)            ; +0x44 bit0 = 0
0x571c80  cmp r5,#0 ; beq 0x571b1e
0x571c86  strb r6,[0x1a68c20+ch]        ; clear the open flag (error only)
```

### 4.1 The per-iteration request

| Offset | Value | Notes |
| --- | --- | --- |
| `+0x00` | `0x28` | message size |
| `+0x10` | `0` | op 0 = relative delay (`0x00BD109E`); op 1 = absolute (`0x00BD1726`) |
| `+0x18` | `1` | delay, 64-bit low word |
| `+0x1C` | `0` | high word |
| `+0x20` | `0` | mode 0 |

The queue is `0x00910041`; the OSAL object is `0x01D002C0`, its queue object
`0x01D00280`, dispatch `0x00BCF7D5` (the generic sync wrapper) and the user handler
`0x00BD1930` [O, `cp-run-091`]. `0x00BD1930` writes its result to `[msg+0x14]`.

### 4.2 What the delay needs from hardware

`0x00BD109E` inserts a timer node into the list at `0x011A71CC`/`0x011A71EC` and arms
the **PBL timer** channel through the HAL (`0xBDE670` ctrl/compare, `0xBDE73A` compare
arm, `0xBDE762` W1C flag) [O]. The compare-match interrupt is the image's static
INTNO entries 83..86 (`0x00E8CB04`..`0x00E8CB58`): INTIDs **413..416**, handlers
`0x005F29D8`/`0x005F2C10`/`0x005F2C18`/`0x005F2C20` (channel 0..3) [O].

Without that event the loop cannot iterate, so the 999-unit timeout can never fire and
the open flag stays 1. That is exactly the E9221 plateau.

## 5. The completion path (unmodelled and not needed)

* Completion is a RAM byte `0x01A68C22 + ch`, not an MMIO bit [O].
* Only the ADC ISR callbacks write it: `0x00BD8ED8` (`strb r1,[r0]`) and `0x00BD8EE6`
  (`strb r1,[r0,#1]`) [O].
* The dispatcher is `0x00BD8EA6`: test `+0x0C` bit 0 (`0xBD8BD0`), acknowledge with
  `+0x0C` bit 4 (`0xBD8BE0`), then tail-call `0x019CC650 + ch*4` [O].
* The image's static INTNO table names the two ADC interrupts: entry 10 = INTID
  `0x1C4` (452), handler `0x00BD8EA1`; entry 11 = INTID `0x1C5` (453), handler
  `0x00BD8ED3` [O]. `ena_int(452/453)` is called at `0x571B98`.
* The standalone machine models `0xF1040000`/`0xF1041000` as plain storage: it
  produces no conversion, so the completion byte is never written [O]. Nothing needs
  it: the guest's own timeout path is the documented behaviour when the conversion
  does not complete.

## 6. Machine contract

| Window | Model | Notes |
| --- | --- | --- |
| `0xF1040000` (`cp-adc0`), `0xF1041000` (`cp-adc1`) | 4 KiB plain storage, 16-bit-safe | no conversion, no status bit, no interrupt |
| `0xF1042000` (`a6700-timer`) | counter + optional compare | `cp-timer-irq=on` adds the compare match/IRQ on INTIDs 413..416 |
| `0xF1056000`+ | `cp-dma-window=on`: two 4 KiB plain pages (`0xF1056000`/`0xF1057000`) | [A] reset 0 = idle, no command execution, no completion IRQ; see [A6700_CP_PL330.md](A6700_CP_PL330.md) |

`cp-timer-irq` is default off, so every pre-E9224 receipt ("compare <- … (no
reload/irq)", `0x0094` plateau, `0x01A68C20 = 1`) is reproduced byte-for-byte by the
default machine [O, `cp-run-102` vs `cp-run-090`].

## 7. What must not be done

* Do not write `0x01A68C22` to advance the boot: it is the ISR's byte and would fake a
  conversion.
* Do not shrink the 999-unit timeout or NOP the send at `0x571C38`.
* Do not re-create the semaphores at `0x00E7ECE0` "as signalled" — they are taken and
  released by the same path and are not the park (E9221 §6).
* Do not model `0xF1056000` as always-ready storage: its control word is tested
  (`tst r0,#0xf`) and the correct reset value is still [U].
