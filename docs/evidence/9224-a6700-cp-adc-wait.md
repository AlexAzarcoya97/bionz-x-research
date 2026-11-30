# E9224 - ILCE-6700 CP: the entry-0x94 (`pbl_adc`) wait is the OSAL 1-tick delay and needs the PBL-timer compare IRQ

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or host
`/dev/mem` access. Follows [E9221](9221-a6700-cp-init2-boot-stage.md) and
[E9223](9223-a6700-cp-loader-multicore-step-barrier.md). The static decode is also
written up in [../A6700_CP_ADC.md](../a6700-cp/A6700_CP_ADC.md). Labels: **[O]** observed in
bytes, disassembly, machine source or a recorded guest measurement; **[I]** inference;
**[A]** assumption (a chosen value, not derived); **[U]** unknown.

**Result.** `tsk_init` entry `0x94` is `0x00BD8FB8` (`pbl_adc` init). Its channel-0
`pbl_adc_open(0)` retry loop re-reads the ADC completion byte, but the *block* is not an
ADC wait: every iteration issues a 1-unit **OSAL relative delay** to queue `0x00910041`
and blocks in the CP's own PBL-timer service. The delay can only complete if the PBL
timer's compare-match interrupt is delivered, and `sony-a6700-cp` never produced that
event ("compare <- ... (no reload/irq)"). The new opt-in `cp-timer-irq=on` supplies
exactly that event on the INTIDs the image registers (413..416, the image's own static
INTNO table). With it, the loop iterates, takes its documented 999-unit timeout at
`0x571C4C`, clears the channel, returns `-6`, `0x0094` returns, and the boottime ring
records `0x0095`, `0x0096` and `tsk_init end`. Without it the plateau is byte-for-byte
E9221/E9223. The new first unmapped access is `0xF1056000` (PL330/DMA330) at
`0x00BD9C8A`.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | 2,351,065 B, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 B, SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/cp-fw/loader_spi.bin` | 39,184 B, SHA-256 `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` |
| `artifacts/a6700-boot/cp-fw/MIS.bin` | 119,296 B, SHA-256 `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c3231…` / `93309381…` (E9223 §1) |
| QEMU before this change | `0e58c6958023095232cf799e84493e36938eefd48095b9ffccd430cfe8fdb819` (33,915,728 B) |
| QEMU after this change (final) | `914b2cecfafd4aab1e9ebd9b689127aed6076f2791fbd5d661086de681f3ded6` |
| QEMU intermediate (comment-only difference) | `5a5f17731b3827928b3d32075549a7a5096bfefeff6502000ba19be99ece1ce1` |
| QEMU first model attempt (wrong GIC line) | `2f3c8fd1cdcac5d3c2bf7ae3fa89a9fb2d0ded6baadb360c2dfb7fff090b53ab` |
| `hw/arm/sony-a6700-cp.c` after this change | SHA-256 `a837b6495ecc1b794a3c8d3422d8d1b7ddb4c95aabfedf1ce9b9c207eefe6852`; the current tree is `f79bbe47eb99bddf9d9b998568cba134cc2e15753eb8a73a03f576a9bcc1140a` after comment-only fixes |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `0007cb1294feeaf8db7e614d5d11e7239e7c3432f54e9808ee80950269ab20df` |
| `tests/test_a6700_cp_run.py` after this change | SHA-256 `42e44943da605d73a0bc6c10ebbf7b994de23d02c3357553536058e2794686dd` |

Tools: capstone 5.0.7 (`~/qemu-a6700-build/venv`), the shared Ghidra 12.1.4 CP program
`/cp/cpapp-b.bin` over `http://127.0.0.1:8089` (read-only `force_decompile`), the
observer-free runner `python3 -m tools.research.a6700_cp_run`, and QEMU's own
`-d exec,nochain -dfilter` TB trace (no gdbstub, no stepping).

The run shape is E9223's constructed input: `--loader-exec --pcie-ep-respond --cores 4`
with `Backup-mapB.bin`, `DmmCfg.bin` at `0x09A08E00` and the four loader fixtures.
Every run directory below is git-ignored and preserved under `artifacts/a6700-boot/`;
most hold a `summary.json` with the exact command, the input SHA-256 list and the QEMU SHA;
`cp-run-101` instead has `command.txt` and the ad-hoc poller receipt described below.

| Run | QEMU | Options | Verdict |
| --- | --- | --- | --- |
| `cp-run-090-adc-diag` | `0e58c695…` | default, dump at 20 s | `exited` (harness quit), no UNMAPPED |
| `cp-run-102-default-after` | `5a5f1773…` | default, dump at 20 s | same cells as 090 |
| `cp-run-099-control-noirq` | `5a5f1773…` | `--mmio-stop off`, **no** `--cp-timer-irq` | `exited`, **0** UNMAPPED, tail `0x0094` |
| `cp-run-095-timerirq` | `2f3c8fd1…` | first attempt: `--cp-timer-irq` with the GIC line set to `413+i` (INTID 445) | `exited`, tail `0x0094` (failed model attempt) |
| `cp-run-097-timerirq-diag` | `5a5f1773…` | `--cp-timer-irq --mmio-stop off`, dump at 20 s | `exited`, 0x0095/0x0096/`tsk_init end` |
| `cp-run-096`, `-098`, `-100`, `-101` | `5a5f1773…` | `--cp-timer-irq`, fail-closed | exit 2, stop `0xf1056000` pc `0x00bd9c8a` |
| `cp-run-103-timerirq-final` | `914b2cec…` | `--cp-timer-irq`, fail-closed, final binary | exit 2, same stop |
| `cp-run-104-default-final` | `914b2cec…` | default, final binary, dump at 20 s | tail `0x0094`, `0x01A68C20 = 1` |
| `cp-run-105-timerirq-registry` | `914b2cec…` | `--cp-timer-irq --mmio-stop off`, registry/steps/stage dumps | registry `0x025B6A68`, stage `0x0D` |
| `cp-trace-005-unimp` | `0e58c695…` | `-d unimp`, default | `compare <- … (no reload/irq)` |
| `cp-trace-006-timerirq` | `5a5f1773…` | `-d unimp --cp-timer-irq` | `compare <- … (armed)`, one `compare match` |
| `cp-trace-007-timerpath` | `5a5f1773…` | `-d exec,nochain -dfilter 0xbd9c00+0x300,0xbd8f00+0x200,0x5f29d0+0x60,0x571a00+0x400` | the loop ↔ ISR ↔ timeout chain |
| `cp-run-091-adc-objects`, `cp-run-094-intctl` | `0e58c695…` | default, heap dumps | object graph and GIC bases |

Raw `-d exec` logs above 50 MB (`cp-trace-003`, `cp-trace-004`) were removed after the
analysis (AGENTS §3 log-size rule); `cp-trace-004/key-lines.txt` keeps the ADC-burst
sequence and the task-migration marker that the record relies on. `cp-trace-005`,
`-006` and `-007` are small and kept whole.

The exact command of the fail-closed model run (`cp-run-101`, from `command.txt`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-5a5f1773 \
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-101-timerirq-window \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20
```

The QEMU binary used by the final receipts is snapshotted at
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-914b2cec`
(SHA-256 `914b2cecfafd4aab1e9ebd9b689127aed6076f2791fbd5d661086de681f3ded6`);
`qemu-system-aarch64-5a5f1773` is the same build one comment earlier. The final
fail-closed and default receipts are `cp-run-103-timerirq-final` and
`cp-run-104-default-final`, produced with
`QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-914b2cec`.

`cp-run-097` is the same with `--mmio-stop off`; `cp-run-099` is the same as 097 with
`--cp-timer-irq` removed. `cp-run-101` was started through
`artifacts/a6700-boot/analysis/cp-boot-win-probe.py` (HMP `pmemsave` polling only),
because the fail-closed stop happens sooner than any wall-clock `--dump-after`; the
probe's last complete ring copy is the one analysed in §5.

## 2. What the task actually waits on (decode)

The E9221 attribution ("the loop parks in a lock or an OSAL call") is now resolved to
an instruction sequence, not a candidate list.

### 2.1 `pbl_adc_open(0)` is a delay loop, not an ADC-completion poll

`0x571AEC` writes the channel-0 registers, clears the RAM completion byte, writes the
start bit at `+0x04`, and then (`0x571BE6..0x571C48`) [O, capstone + Ghidra]:

```
0x571be6  bl 0xbd16e0              ; CNTPCT/2 (microseconds)
0x571bec  ldrb r0,[0x01a68c22+ch]  ; completion byte
0x571bf0  cmp  r0,#1 ; beq 0x571c64
0x571bf4  ...                       ; build the request (see 2.2)
0x571c08  bl 0xbd16e0              ; stamp
0x571c0c  subs/sbcs  elapsed
0x571c14  subs.w r0,r2,#0x3e8 ; sbcs r0,r3,#0
0x571c1c  bhs 0x571c4c             ; elapsed >= 999 -> timeout
0x571c1e  ...                       ; write the 0x28-byte request
0x571c38  bl 0x558f38              ; osal_snd_sync_direct(0x00910041, req)
0x571c3c  ldrb r0,[0x01a68c22+ch]
0x571c46  cmp  r0,#1 ; bne 0x571c08
0x571c4c  ...                       ; timeout: log, r5 = -6
0x571c58  ... 0x571c66 dis_int ; 0x571c7c clear +0x44 bit0
0x571c80  cmp r5,#0 ; beq 0x571b1e
0x571c86  strb r6,[0x1a68c20+ch]    ; clear the open flag on error
```

So the loop has exactly two exits: the completion byte (only an ADC ISR writes it) and
the 999-unit elapsed-time timeout. The E9221 cells (`0x01A68C20 = 1`,
`0x01A68C22 = 0`, `0x019CC650 = 0x00BD8ED9`) prove neither had happened by 45 s.

### 2.2 The 1-unit request at `0x571C38` is an OSAL relative delay

`0x571BF4..0x571C36` builds a 0x28-byte message on the stack [O]:

| Offset | Value | Meaning |
| --- | --- | --- |
| `+0x00` | `0x28` | message size |
| `+0x10` | `0` | operation `0` |
| `+0x18` | `1` | delay, 64-bit units (low word) |
| `+0x1C` | `0` | high word |
| `+0x20` | `0` | mode `0` |

`osal_snd_sync_direct` (`0x558F38`, Ghidra `FUN_00558f38`) masks the id to `0x0041`,
looks the OSAL object up (`0xBCF53A`), walks to its queue object (`[obj+0x14]`), and
calls the queue's registered sync handler through the generic wrapper at `0xBCF7D4`
with `r0 = msg+0x10`. The runtime object graph for `0x910041` [O, `cp-run-091`]:

```
[0x011DF8D0] bucket chain -> 0x01CF81C0[1] = 0x01D002C0   OSAL id object 0x0041
0x01D002C0 + 0x14                      = 0x01D00280        queue object
0x01D00280 + 0x08                      = 0x00BCF7D5        dispatch (sync wrapper)
0x01D00280 + 0x14                      = 0x00BD1931        user handler = 0x00BD1930
0x01D00280 + 0x18                      = 0                   handler context
```

`0xBD1930` switches on `[r0]` (the operation byte at `msg+0x10`) [O]:

```
0xbd1930  ldr r0,[r4] ; cmp r0,#1 ; beq -> 0xbd1726     ; op 1 = absolute wait
0xbd193c  cbnz r0, -> -0x400
0xbd193e  mov r0,r4 ; 0xbd1940 bl 0xbd109e              ; op 0 = relative delay
0xbd1956  str r0,[r4,#4]                               ; reply word
```

`0xBD109E` (`FUN_00bd109e`, no Ghidra function: decoded by hand) computes
`deadline = CNTPCT/2 + delta`, fills a 0x30-byte timer node, links it into the list
guarded by the spinlock at `0x011A71EC` (`0xBD1126 bl 0xBCF37C`), calls `0xBD0F18`
(`0xBD1138`) and `0xBD19C8` (`0xBD1144`), and dispatches through the table at
`0x011A71FC` (`0xBD19FC`/`0xBD1A10`), whose callback is the pbl-timer daemon
`0xBD1406`; that daemon blocks in `osal_rcv_msg_tmo(0x00910043, &msg, -1)`
(`0xBD1696`) [O for the call chain and the blocking receive; I for "the timer ISR's
notification message is what wakes it"].

### 2.3 The wait is released only by the PBL-timer interrupt

The timer the delay arms is the **PBL timer block at `0xF1042000`**, not a kernel
tick: the CP's own HAL writes `0xF1042000 + ch*0x1000`, ctrl `+0x0`, flags `+0x4`,
compare `+0x8`, counter `+0xC` (`0xBDE670`, `0xBDE73A`, `0xBDE6F4`, `0xBDE8AA..0xBDE96B`)
[O], and the machine's `-d unimp` log shows those writes from ctrl `0x1022`/`0x1122`
(START|compare-arm|IRQ-enable|1 MHz) with compare = now + delta [O, `cp-trace-005`].

The interrupt registration is the image's own static INTNO table at `0x00E8C1F0`
(0x1C-byte entries: `+0x0C` INTID, `+0x14` Thumb handler), entries 83..86 [O]:

| Entry | Address | INTID | Handler | Reads |
| --- | --- | --- | --- | --- |
| 83 | `0x00E8CB04` | `0x19D` = 413 | `0x005F29D8` | `mov r0,#0; b 0x5F29E0` |
| 84 | `0x00E8CB20` | `0x19E` = 414 | `0x005F2C10` | `mov r0,#1; b 0x5F29E0` |
| 85 | `0x00E8CB3C` | `0x19F` = 415 | `0x005F2C18` | `mov r0,#2; b 0x5F29E0` |
| 86 | `0x00E8CB58` | `0x1A0` = 416 | `0x005F2C20` | `mov r0,#3; b 0x5F29E0` |

`0x5F29E0` reads the channel handle from `0x011EF000 + ch*12`, clears the channel's
flag word through `0x5F37C4`/`0x5F3798` (`0xF1042000 + ch*0x1000 + 0x4`, W1C bit 0)
and dispatches `0x019CCB08[ch]` [O].

**The machine never delivered that event.** With `compare_irq` off, the reused
`a6700-timer` model stores ctrl/compare and logs `compare <- … (no reload/irq)`; the
IRQ outputs are unconnected [O, `cp-trace-005`, machine source before this change].

## 3. The model: `cp-timer-irq=on` (opt-in, default off)

`hw/arm/sony-a6700-cp.c` gains one boolean property. When on:

* the `a6700-timer` device is created with `compare-irq=true`, i.e. the
  compare-match/level-IRQ contract E9210 already established for the AP machine
  (`a6700_timer_match` sets the `+0x4` flag and raises the channel line while
  ctrl bit 1 is set; a `+0x4` W1C write clears it), and
* timer channels 0..3 are connected to GIC **input lines** 381..384
  (`CP_TIMER_SPI0 = CP_TIMER_INTID0 - 32`), which the GIC maps to INTIDs 413..416 —
  the CP's own registration, not an invented number.

The line/INTID offset is the one the AP machine already uses
(`A6700_TIMER_SPI0 200 /* GIC INTID 232 = SPI 200 */`, `sony-a6700.c`); the first
version of this change connected `qdev_get_gpio_in(gic, 413 + i)` directly, which the
GIC turns into INTID 445+i, and that run (`cp-run-095`) showed no change at all [O].
It is kept in the record as a failed model attempt.

Nothing else is added: no ADC conversion, no completion byte write, no queue
injection, no code patch. The counter rate (base 4 MHz, `>> (ctrl & 3)` = 1 MHz for
the observed `0x1122`) and the 0x100 one-shot arm bit are the device's existing,
documented contract; the guest chooses the compare values.

## 4. What the model changes, instruction by instruction

`cp-trace-007` (`-d exec,nochain` restricted to the ADC loop, the entry-0x94 tail and
the timer ISR) shows the loop body repeating [O]: five iterations of
`0x571c1e`/`0x571c26` (build request), `0x005F29D8` (timer channel-0 ISR),
`0x571c3c` (send returned) and `0x571c08` (next stamp) in the captured window, then
`0x571c4c` and the timeout body. The per-iteration cost is therefore about 200 of the
999 units (the loop is not a 1-unit-per-iteration spin).

```
0x571c1e  ...                          ; build the 1-unit delay request
0x571c26  0x005f29d8 0x005f29e0 ...    ; timer channel-0 ISR runs
0x571c3c  ldrb r0,[0x01a68c22]         ; the send returned
0x571c08  stamp ; 0x571c0c elapsed
0x571c1e  ...                          ; next iteration
...
0x571c4c  timeout (elapsed >= 999)
0x571c54  mvn r5,#6                    ; -6
0x571c6a 0x571c76 0x571c80 0x571c86    ; dis_int, +0x44 bit0 = 0, clear open flag
0x571b1e  return -6
0x00bd90f2 0x00bd90f6                  ; back in 0xBD8FB8, epilogue (pop {r4,r5,r7,pc})
```

`0xBD8FB8` then returns to the `tsk_init` loop, which logs and calls `0x0095`
(`0xBDA5E6`) and `0x0096` (`0x00572E18(5)`); that entry's `bl 0xBD9C38` at `0x572E1C`
is the PL330/DMA330 channel initialiser, and its `ldr r0,[0xf1056000]` at `0xBD9C8A`
is the first unmapped access [O, static chain `0x153414 -> 0x572E18 -> 0xBD9C38`].

Measurement at 20 s with `--cp-timer-irq --mmio-stop off` (`cp-run-097`) [O]:

| Cell | E9221/E9223 default | `cp-timer-irq=on` |
| --- | --- | --- |
| `0x019CC650` / `0x019CC654` | `0x00BD8ED9` / `0` | `0x00BD8ED9` / **`0x00BD8EE7`** |
| `0x019CC658` / `0x019CC65C` | `1` / `1` | `0` / `0` |
| `0x01A68C20` | `01 00` | `00 00` |
| `0x01A68C22` / `0x01A68C23` | `00` / `00` | `00` / `00` |
| boottime tail | `tsk_init call 0x0094` | `… 0x0095`, `0x0096`, `tsk_init end` |

Reading: channel 0's open took the timeout path, cleared its open flag (`0x571C86`),
returned `-6`, so `0x57255C` took its error path and cleared `0x019CC658` [O]. Channel 1
then ran its own `pbl_adc_open(1)` and timed out too (`0x019CC654 = 0x00BD8EE7` is
written at `0x571B7C` inside the ch1 open; `0x019CC65C = 0` is ch1's error clear) [O].
The ADC completion byte was never written, because no ADC conversion model exists and
none is claimed.

The rest of the constructed boot state is unchanged under the model (`cp-run-105`,
20 s): registry `0x019D8070 = 0x025B6A68`, cfg `0x019D8074/78 = 0x09A08E00` /
`0x0000ABC4`, boot stage `0x011C7314 = 0x0D`, i.e. the same values E9223 recorded with
the timer IRQ off [O]. Only the ADC cells and the boottime tail move.

After `tsk_init end` the same diagnostic run continues to `LIF Init`, `CAIF Task
Initialize`, `ADAM_BOOT`, `Snapshot Debug Image Saved`, and then a data abort
(`DFSR 0x807`, `DFAR 0`) puts the cores in the exception monitor [O]. That abort is a
consequence of the `--mmio-stop off` diagnostic (the unmapped reads return 0, and a
later dereference of a 0 pointer faults); it is not produced by the model itself and
is not the subject of this record.

## 5. Fail-closed receipt: the new first unmapped access

`cp-run-096`/`-098`/`-100`/`-101` (`5a5f1773…`) and `cp-run-103` (`914b2cec…`),
all `--cp-timer-irq`, fail-closed:

```
a6700-cp: UNMAPPED read addr=0xf1056000 size=4 val=0x0 pc=0x00bd9c8a
exit_status 2
```

`0xBD9C38` is the DMA330/PL330 channel initialiser: it builds
`0xF1056000 + ch<<12` (`movw r3,#0x6000 ; movt r3,#0xf105 ; add.w r0,r3,r8,lsl#12`),
reads the channel control word at `0xBD9C8A`, and enables INTIDs `0x138..0x13E`
through `0x5D8C0C` — the same block the AP notes call the PL330 pair
(`0xF1056000`/`0xF1057000`) [O for the code; the label is [I]]. With
`--mmio-stop off` the second page `0xF1057000` also appears, followed by
`0xF3411008`/`0xF3511008`/… (`0xB44894`) and `0xF3480000`-family writes (`0x7744bc`),
i.e. the next device family after the DMA.

The fail-closed stop is therefore reached **after** entries `0x0094` and `0x0095`
returned: `0xF1056000` is read only by `0xBD9C38`, whose only caller is `0x572E1C`
inside `0x00572E18` — the handler the `tsk_init` loop calls as entry `0x0096`
(`0x153412 movs r0,#5 ; 0x153414 bl 0x572e18`), i.e. after `0x153404` logged `0x0095`
and `0x15340E` logged `0x0096` [O, static chain]. The ring copy `cp-run-101` kept is
the last one the poller completed before the exit and was a few milliseconds stale
(it ends at `0x0094`); the `--mmio-stop off` run (`cp-run-097`) is the copy that
shows the `0x0095`/`0x0096`/`tsk_init end` records, and the control (`cp-run-099`)
shows they are absent without the property.

## 6. Controls

| Run | Property | Unmapped policy | Boottime tail | `0x01A68C20` |
| --- | --- | --- | --- | --- |
| `cp-run-090` (old binary) | off | stop | `0x0094` | `1` |
| `cp-run-104` (final binary) | off | stop | `0x0094` | `1` |
| `cp-run-103` (final binary) | **on** | stop | stop at `0xF1056000` in entry `0x0096` | — |
| `cp-run-099` (`5a5f1773`) | off | log/0 | `0x0094` | `1` |
| `cp-run-097` (`5a5f1773`) | **on** | log/0 | `… 0x0095, 0x0096, tsk_init end` | `0` |

`cp-run-104` reproduces `cp-run-090`'s cells exactly, so the property is inert when
off. The pair `cp-run-103` vs `cp-run-104` uses the same final binary and the same
fail-closed policy and differs only in the property: without it the guest plateaus at
`0x0094` and never leaves mapped memory; with it the guest passes `0x0094`/`0x0095`
and stops at the first PL330 access. `cp-run-097` vs `cp-run-099` is the same contrast
under `--mmio-stop off`, where the ring can be read: only the property moves the tail.

## 7. Limits

* The model supplies **one hardware event** (the PBL timer compare match on the
  image's own INTIDs). It does not model an ADC conversion, the ADC completion byte,
  INTID 452/453, the PL330, or any AP message. The 999-unit timeout is the guest's
  own documented path (E9219 §4.5, [I] microseconds), not a simulator shortcut.
* The timer rate: base 4 MHz shifted by `ctrl & 3` gives 1 MHz for the observed
  `0x1122`; that is the `a6700-timer` model's existing contract (E9210), not measured
  on a CP. The 999-unit timeout therefore lands at about 1 ms of guest time [I].
* The delay request's unit is inferred from the pbl-timer HAL's 1 MHz programming; the
  image's own comment string is not available for this queue [U].
* The wakeup protocol (timer list → `0xBD1406` daemon on `0x00910043` → reply) is
  read from the trace and the decompiled handlers; the exact message that wakes the
  sender is [I] because the daemon body is outside every `-dfilter` used here.
* `-d exec,nochain` traces omit nothing for the filtered ranges, but a task can
  migrate between cores, so a per-CPU reading of a filtered trace is wrong in general
  (`cp-trace-004` initially suggested a lost task; a `Stopped execution of TB chain
  before 0xbcf38e` line showed the same task continuing on cpu 1). The conclusions
  above use only sequences that are single-CPU contiguous or are confirmed by the
  data cells.
* The fail-closed stop at `0xF1056000` is reached in entry `0x0096`, so the
  `0x0095`/`0x0096`/`tsk_init end` records are only visible in the `--mmio-stop off`
  diagnostic (the fail-closed poller's last ring copy is a few milliseconds stale).
  The next device model should move that stop.
* The ADC completion path remains unmodelled and unnecessary for this step: the
  constructed input's channel enable bytes (`0x019CC658`/`0x019CC65C` = 1) come from
  BK4 group `0x72` items 6/7 of the constructed map-B volume [A, E9218].

## 8. Next boundary

1. `0xF1056000`/`0xF1057000`: the PL330/DMA330 window that entry `0x0096`
   (`0x00572E18` -> `0xBD9C38`) reads. Eight channel pages of 4 KiB each (`ch<<12`),
   ctrl word at `+0`, INTIDs `0x138..0x13E` enabled through `0x5D8C0C`. A minimal
   declared model needs a read-back contract for the control/status words the
   initialiser tests (`tst r0,#0xf` at `0xBD9C8C`).
2. After the DMA init: `0xF3411008`/`0xF3511008`/`0xF3C11008`… and `0xF3480000`
   family accesses (`0xB44894`, `0x7744BC`), then the data abort with `DFAR 0` seen in
   the diagnostic run.
3. The ADC completion path (INTID 452/453 → `0xBD8ED8`/`0xBD8EE6`) is *not* needed for
   `tsk_init`; it becomes relevant only when a caller expects a real conversion. Do not
   close the 999-unit timeout by writing `0x01A68C22`.

## 9. Files and tests

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (`cp-timer-irq`, wiring, the
INTID derivation comment), `tools/research/a6700_cp_run.py` (`--cp-timer-irq`,
`summary.json` field `cp_timer_irq`), `tests/test_a6700_cp_run.py` (the timer wiring
test now pins the opt-in block and the SPI offset; a new runner-option test).
`tests.test_a6700_cp_run`: 43 tests OK; the whole suite
(`~/qemu-a6700-build/venv/bin/python -m unittest discover -s tests -q`): **3,483 tests
OK, 411 skipped**.

Guardrail registration (mechanical, required by `tests/test_knowledge_map.py`):
`docs/map/sources/qemu-a6700.toml` `records` gains `E9224` inside the already-declared
`deep_reviewed` span `E9205-E9225`, and `python3 -m
tools.research.knowledge_map build` plus `python3 -m
tools.research.render_research_status --write` regenerated the derived
`docs/map/qemu-a6700.md`, `docs/map/index.json`, `docs/images/research-status.svg`,
`docs/images/test-growth.svg` and the README image cache-buster. No other document was
edited by hand.

The claim text `qemu-a6700.toml` C53 still describes the `0x0094` plateau as an
unresolved retry/lock path; its owner should re-word it with this record (the claim
text is not part of the mechanical registration above).
