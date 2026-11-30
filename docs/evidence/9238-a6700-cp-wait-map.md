# E9238 - A6700 CP wait map: init-task waits, device polls and AP-message waits

Date: 2026-11-30. Offline static analysis of the CP image plus a re-read of existing
receipts. No QEMU run, no camera, no USB, SD or host `/dev/mem` access, and no emulator
source change was made for this record (the machine source is only quoted).

Labels: **[O]** observed in bytes, disassembly, decompilation, a recorded guest
measurement or an evidence record; **[I]** inference; **[A]** assumption (a chosen value,
not derived); **[U]** unknown.

The purpose of this map is to answer one question for the standalone `sony-a6700-cp`
runs: *at the plateau after `tsk_init call 0x0094`, what is the CP waiting on, and what
kind of object would have to exist for it to continue?* The answer separates a
hardware-serviced poll (needs a device model) from a message wait (needs a link and a
producer contract). The two are not interchangeable, and neither may be closed by
writing the flag byte.

## 1. Inputs, tools and address convention

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (E9218 §1) |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | constructed, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` (E9218 §1) |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 B, SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` (E9218 §1) |
| Ghidra program | shared server `http://127.0.0.1:8089`, `program=/cp/cpapp-b.bin`, `ARM:LE:32:v7`, base `0x00108000` (A6700_SESSION_SETUP §2.7) |
| Disassembler | capstone 5.0.7, `~/qemu-a6700-build/venv/bin/python`, `CS_ARCH_ARM` / `CS_MODE_THUMB` |
| Pattern index | `python3 -m tools.research.cp_image_index artifacts/a6700-boot/cp-fw/cpapp-b.bin --base 0x108000 query ...` |

Address convention: the image is flat ARM32, so **Ghidra address = runtime VA = file
offset + `0x108000`**. Every address below is a runtime VA and can be used unchanged
against the guest. Ghidra's `ARM:LE:32:v7` choice is a loader guess
(`variant_ambiguous: true`); the instructions quoted here were re-decoded with capstone in
Thumb mode and agree, so the dialect question does not change a quoted encoding. Where a
function is *not* defined in the shared project it is named `FUN_<entry>` only after the
entry was confirmed from a `push {..,lr}` prologue or a call target; otherwise the code is
quoted at its raw address.

Guest receipts re-read (git-ignored, `artifacts/a6700-boot/`): `cp-run-042-devwindows`
(observer-free success, boot-time log dump), `cp-run-043-init1-running` (PC samples),
`cp-run-047-success-cp-adc0`, `cp-run-048-pcs-cp-adc0`, `cp-run-051-device-windows` /
`cp-run-052-device-windows-all` (the 4 KiB `dev-adc0.bin` register dumps),
`cp-run-059-adc-init-cells` (ADC cell dump at 10 s) and
`cp-run-060-adc-open-flags` (the `0x1A68C20` flag word). The last two are other sessions'
receipts read from disk; no run was started here. The run-number space is live
(`cp-run-051`..`071` exist), so §10 names its probes by pattern rather than by a fixed
number.

## 2. The four sampled PCs are not a queue wait

`cp-run-043` sampled core 0 at `0x005E94F8`, `0x00602360`, `0x00602F68`, and `cp-run-048`
at `0x005E94F8`, `0x00602F8C`, `0x006252D8`; cores 1-3 stayed at `0x005E94F8` in both
runs (`summary.json` `pc_samples`). Each address is inside a different kernel primitive:

| Sampled PC | Function | Instruction at that PC | What it is |
| --- | --- | --- | --- |
| `0x005E94F8` | `FUN_005e9488` (entry `0x5E9488`, body to `0x5E9527`) | `msr cpsr_cf,#0x1f` | first instruction after the `wfi` at `0x5E94F4` [O] |
| `0x00602360` | `FUN_0060234c` (entry `0x60234C`, body to `0x60248B`) | `ldr r7,[r0,#0xc]` | GICC_IAR read [O] |
| `0x006252D8` | `FUN_006252d4` (entry `0x6252D4`, 12 B stub) | `mrrc p15,0,r0,r1,cr14` | CNTPCT (physical counter) read [O] |
| `0x00602F8C` | `FUN_00602f7c` (entry `0x602F7C`, 32 B leaf) | `ldr r1,[r1,#0x4]` | read of the per-CPU interrupt-mask word [O] |

Details, with the surrounding instructions:

1. **Idle loop `0x5E9488`.** `0x5E94DC str r5,[r7]` sets a "warming" flag (`r5=1`,
   `r7 = ctx+0x40`), `0x5E94F0 bl 0x5EA42C` runs the scheduler hook, `0x5E94F4 wfi`
   sleeps. On wake the CPU executes `0x5E94F8 msr cpsr_cf,#0x1f` (system mode, IRQ/FIQ
   enabled) then `0x5E94FC msr cpsr_cf,#0x9f` (IRQ/FIQ masked), tests the event word
   `0x5E9500 ldr r8,[r6]` and loops to `0x5E94DC` while it is zero. Decompiled form:
   `do { *(ctx+0x40)=1; FUN_005ea42c(per_cpu); WaitForInterrupt(); } while (*(ctx+8)==0);`
   So `0x005E94F8` is *inside the idle task, immediately after `wfi`*, not a wait object
   [O].
2. **GIC dispatch `0x60234C`.** `0x60235C ldr r0,[r6,#8]` loads the CPU-interface base,
   `0x602360 ldr r7,[r0,#0xc]` reads the acknowledged INTID; `0x602368 bfc r4,#0xa,#0x16`
   keeps bits[9:0]; `0x602374 cmp r4,#0x3fc` treats `>= 0x3FC` as spurious;
   `0x602384 ldr r1,[r0,#0x14]; 0x602388 str r1,[r0,#0x4]` copies RPR into PMR;
   `0x6023D0`/`0x602418 blx r2` call the per-INTID handler; `0x602424 str r7,[r0,#0x10]`
   writes EOIR; `0x602454 str r8,[r0,#0x4]` restores PMR. The offsets `+0xC` (IAR),
   `+0x4` (PMR), `+0x14` (RPR), `+0x10` (EOIR) are the ARM GICv2 CPU-interface layout
   [O for the offsets; I for "GIC-400", which is also what the machine maps at
   `0xF13A1000`/`0xF13A2000`, `sony-a6700-cp.c:54-63`].
3. **CNTPCT `0x6252D4`.** `0x6252D4 isb sy; 0x6252D8 mrrc p15,0,r0,r1,cr14; 0x6252DC bx lr`.
   A 64-bit physical-counter read; nothing is waited on. It is the timestamp source used by
   the ADC retry loop in §5 (`FUN_00bd16e0`), so its presence in a sample means "time was
   being read", not "a message was expected" [O].
4. **Interrupt mask `0x602F7C`.** `return *(int*)(*(int*)(0x019DBCF0) + 4) >> (*(int*)(0x019DCF00) & 0xff)`
   — the address is built by `0x602F7C movw r0,#0xbce8 / 0x602F84 movt r0,#0x19d`
   (`0x019DBCE8`), `0x602F88 ldr r1,[r0,#8]` (`0x019DBCF0`, a pointer to the current
   CPU's control block), `0x602F8C ldr r1,[r1,#4]` (the mask word), `0x602F90 ldr r0,[r0,#0x1218]`
   (`0x019DCF00`, the bit index) [O]. **Correction to the earlier wording:** `0x00602F8C`
   is the *read* in this getter; the read-modify-**write** swap of the same field is
   `FUN_00602f48` at `0x602F68 ldr r12,[r3,#4]` (old value) and
   `0x602F6C str r0,[r3,#4]` (new value), returning `old >> shift` at `0x602F74`. The
   `cp-run-043` sample `0x00602F68` therefore sits on the swap's own load, and the
   `cp-run-048` sample `0x00602F8C` on the getter. Either way it is per-CPU IRQ-mask
   bookkeeping [O].

**Consequence.** A PC sample in this set says "the CPU was idle, taking an interrupt, or
reading the counter". None of them is evidence that the guest is blocked on a queue, a
semaphore or a message. The sampler also cannot see a *blocked* task: a task parked in
`osal_rcv_msg_tmo(..., -1)` contributes no PC at all, because the core runs the idle loop.
The plateau must therefore be attributed from the *data* the init task left behind (§4,
§5), not from the sampled PCs [O/I].

## 3. The init call table of `USER_TSK_INIT2`

The task body is at `0x00153354` (`push {r4,r6,r7,lr}`, `pop` at `0x001535AA`). It logs each
call id through the helper at `0x001535BC` and then calls the handler; the ids are
`movs r0,#<id>` immediately before the `bl` [O]:

| Logged id | Instruction | Handler called | Handler role (this record) |
| --- | --- | --- | --- |
| `0x0010` | `0x15339E` | `0x00673D02` | not examined here |
| `0x0030` | `0x1533A8` | `0x00C036EA` | not examined here |
| `0x0040` | `0x1533B2` | `0x00795804` | stream/link family (E9219 §3 decodes `0x00795736`) |
| `0x0050` | `0x1533BC` | `0x00B8D302` | not examined here |
| `0x0060` | `0x1533C6` | `0x00679D08` | not examined here |
| `0x0080` | `0x1533D0` | `0x00BDA6EA` | not examined here |
| `0x0091` | `0x1533DA` | `0x00580EA4` | `boot_init_dsp_drv_uart` (E9219 §4) |
| `0x0092` | `0x1533E4` | `0x00BDC424` | not examined here |
| `0x0093` | `0x1533EE` | `0x00BDE390` | not examined here |
| **`0x0094`** | `0x1533F8` | **`0x00BD8FB8`** | ADC init, §4 |
| **`0x0095`** | `0x153402` | **`0x00BDA5E6`** | register queue `0x007302F0`, §9 |
| `0x0096` | `0x15340C` | `0x00572E18` with `r0=5` | not examined here |

There is no `0x0020` and no `0x0070` id in the body, which matches the log. In the
`cp-run-042` boot-time log the last emitted line is `0: 2AC M  tsk_init call 0x0094`
(`boottime.strings.txt:53`) and `tsk_init end` is never printed. Across the 38 boot-time
dumps present while this record was written: 22 reach `0x0094` and **none of them prints
`0x0095`** (`cp-run-040`, `042`, `043`, `047`..`060`, `065`); 10 stop at `0x0030` (their
`0x0040` handler never ran); 6 earlier runs have no `tsk_init` lines at all.

Because the emit order is *log then call*, the missing `0x0095` line means **the `0x0094`
handler never returned** — it is not that `0x0095` was skipped in the table [O/I]. Two
observations bound the position inside `0x00BD8FB8`:

* the ch0 ADC handler pointer cell `0x019CC650` holds `0x00BD8ED9` and the ch1 cell
  `0x019CC654` is still `0` (`cp-run-059-adc-init-cells`, 10 s), while the "channel
  enabled" bytes `0x019CC658`/`0x019CC65C` are both `1`;
* `0x019CC650/654` are built at three sites: `pbl_adc_open` writes the per-channel
  default (`0x571B66`/`0x571B7C`, `0xBD8ED9`/`0xBD8EE7`), `pbl_adc_set_func` overwrites
  ch0 with the `0xBD8F3F` callback (`0x571F86`), and the dispatcher `0x00BD8EA6` *reads*
  the cell to tail-call it (`0xBD8EBA`/`0xBD8EC6 bx r1`); the channel bytes are set by
  `0x00BD8FB8` *before* it calls `pbl_adc_set_ch`. The cell still holding the open-time
  `0xBD8ED9` is therefore consistent with `set_func` not having stored — either not
  reached, or its 10-try busy poll on `0xF1040010` bit0 failed — so the cell alone does not
  fix the stop point, but the ch1 cell being `0` does [O].

So the init task reached `pbl_adc_set_ch(0)` and did not return from it; `pbl_adc_set_ch(1)`
never started [O for the cells; I for the attribution]. Note also that the logger
`0x001536B0` hard-codes the task field `mov.w r3,#0x2ac` at `0x1536E4`, so the `2AC` in
those lines is a compile-time constant, not a runtime read of the current TCB — it is
still the strongest available identification of the `USER_TSK_INIT2` thread [O].

## 4. `0x00BD8FB8` (call `0x0094`): what it does, step by step

Decompiled and instruction-checked; all [O] unless marked.

| Step | Address (instruction) | Action |
| --- | --- | --- |
| 1 | `0xBD8FC4 bl 0xBD8C5C` | walks the two semaphore ids in the array at `0x00E7ECE0` = `{0x007201DE, 0x007204C4}` (`0xBD8C66 movw #0xece0 / 0xBD8C6E movt #0xe7`; `0xBD8C72 ldr.w r5,[r8,r6,lsl #2]`), calls `osal_stat_sem` (`0xBD8C7A bl 0x556F94`), and if the reported count is `1` calls `osal_sig_sem` (`FUN_00557294`, BUG_ON string `s_osal_sig_sem`). These are the two **per-channel exclusive locks** of §5 |
| 2 | `0xBD8FC8 movw #0xe488 / 0xBD8FD0 movt #0x16a` + `0xBD8FD4 bl 0x612924` | `memset(0x016AE488, 0xff, 0x30)` (the 12-sample ADC buffer) |
| 3 | `0xBD8FD8 movw r4,#0x205 / 0xBD8FDE movt r4,#0x72`; `0xBD8FF6 adds r4,#1` | same stat/sig on semaphore ids `0x00720205` and `0x00720206` |
| 4 | `0xBD900E movs r4,#4 / 0xBD901C movt r4,#0x72`; `0xBD9028 add r0,r4,#0x14`; `0xBD902C bl 0x558884` | `osal_reg_sync_msg_queue_cb(0x00720018, &0x019CC660, 0xBD90FB)` |
| 5 | `0xBD9030 movw r0,#0x835 / 0xBD903E movt r0,#0x9072`; `0xBD904A bl 0x558884` | `osal_reg_sync_msg_queue_cb(0x90720835, &0x019CC664, 0x572419)` |
| 6 | `0xBD9058` (id `0x00720004`), `0xBD907C` (`0x00720005`), `0xBD9098` (`0x00720006`), `0xBD90BC` (`0x00720007`), all `bl 0xBCCC92` | BK4 reads, **group `0x72`** (`FUN_00bccc92` takes `(id & 0xffffff) >> 16` as the group lock index). Results: `0xBD906E str r0,[0x019CC668]` (byte != 0), `0xBD9090 str r0,[0x011A7AF8]`, `0xBD90B8 str r0,[0x019CC658]`, and the fourth into `0x019CC65C` |
| 7 | `0xBD90DC cmp r1,#1; 0xBD90E0 movs r0,#0; 0xBD90E2 bl 0x57255C`; `0xBD90E8 cmp r0,#1; 0xBD90EC movs r0,#1; 0xBD90EE bl 0x57255C` | `pbl_adc_set_ch(0)` when `[0x019CC658]==1`, then `pbl_adc_set_ch(1)` when `[0x019CC65C]==1` |
| 8 | `0xBD90F2 bl 0x56E2EC` → `0x56E2EC bl 0x67AAD8` | registers the name pointer `0x0056E2FC` = `"adc"` with callback `0x011A75EC` = `0x00F20A41` in the 64-entry table counted by `0x016E5C34` (`FUN_0067aad8`: valid byte `0x01A16620+i`, name `0x016E5D38+4i`, callback `0x016E5C38+4i`) |

Corrections to the working wording, each with its evidence:

* **"opens two sem ids"**: the array at `0x00E7ECE0` holds two *ids*; the operation is
  `osal_stat_sem` then, if the count is `1`, `osal_sig_sem` — a signal, not an open [O].
* **"reads BK4 groups 0x20/0x72"**: only **group `0x72`** is read here
  (`0x00720004..7`; the two semaphore ids `0x00720205/6` and the two array ids
  `0x007201DE/0x007204C4` carry the same `0x0072` high half). A linear movw/movt sweep of
  the ADC code regions (`0xBD8000..0xBDA800`, `0x56E000..0x56F400`,
  `0x570000..0x575000`) finds **no** `0x0020xxxx` construction at all, so no group-`0x20`
  id is built in this path. Group `0x20` is therefore [U] at best: not supported by the
  bytes this record read.
* **"registers the `adc` boot-time task"**: `FUN_0067aad8` stores a `{name, callback}`
  pair in a table; the table *is* read back (by `FUN_001A6D38`, which references
  `0x016E5C38`, `0x016E5D38` and `0x01A16620`), so this is a named-callback registry.
  Whether a task is created from it is [U]. The registration itself is [O].
* The two queue keys are *not* the same kind of object. `0x00720018` has bit31 clear;
  `0x90720835` has bit31 and bit28 set, i.e. it carries the same high-nibble pattern
  (`>> 28 == 0x9`) that E9212 records as "routed to the other chip" — so the second
  registration names an **AP-addressed** queue and the first a CP-local one [O for the
  constants, I for the routing]. The OSAL object lookup itself only uses the low bits
  (`FUN_00bcf53a`, `(id & 0x7fff) >> 9` bucket), so the high bits are transport
  selection, not object identity [O].
* The `FUN_00559190` tag test (`param_1 >> 0x10 & 0xfff` against `0x3E`/`0x8F`/`0x110`) is
  **not** a routing decision: it runs only when the direct send has already failed with
  `-0x3FF` and decides whether the UIPC error notifier `FUN_00557a30` runs. It must not be
  quoted as evidence of "which ids are local" [O].

## 5. The ADC wait: device-poll flag, local lock, local kick

`pbl_adc_set_ch(0)` (`0x57255C`) calls, in order: `pbl_adc_open` (`0x571AEC`),
`FUN_00571FDC(0, &0x011A7AF8)`, `FUN_00571E7C(0, 1)` (its failure logs
`[ADC_DEBUG]: pbl_adc_set_trig(%d)`), `FUN_0057209C(0, 1)` (`pbl_adc_set_repeat`, its own
string `s_pbl_adc_set_repeat_005720fc`), `ena_int` (`0x5D8C0C`) with the INTID from
`0x005726D8+ch*4`, `FUN_00571EF4(0, 0xfff, 0xBD8F3F)` (`pbl_adc_set_func`) and
`FUN_00571E04` (`pbl_adc_set_mode`) [O]. The channel-set entry itself has no string of its
own; `pbl_adc_set_ch(0, %x)` is only the *debug shell* label at `0x56DFF0` [O].

`pbl_adc_open(0)` (`0x571AEC`) is where the blocking would occur:

```
0x571B66  ldr r0,[0x00E7ECE8 + ch*4]     ; handler 0x00BD8ED9 for ch0
0x571B7C  str r0,[0x019CC650 + ch*4]
...
0x571BD6  movw r6,#0x8c22 / movt r6,#0x1a6   ; 0x01A68C22 completion flags
0x571BE0  strb r5,[r6,r4]                    ; clear the flag for this channel
0x571BE6  bl 0xBD16E0                        ; read CNTPCT (→ 0x6252D8) into sb:fp
0x571BEC  ldrb r0,[r6,r4]                    ; ISR flag for this channel
0x571BF0  cmp r0,#1                          ; already set?
0x571C08  bl 0xBD16E0                        ; read CNTPCT again
0x571C0C  subs.w r2,r0,sb / sbc.w r3,r1,fp   ; elapsed = now - t0
0x571C14  subs.w r0,r2,#0x3e8 / sbcs r0,r3,#0 ; compare with 1000
0x571C1C  bhs 0x571C4C                       ; elapsed >= 1000 → timeout, r5 = -7
0x571C38  bl 0x558F38                        ; osal_snd_sync_direct(0x00910041, msg28)
0x571C44  ldrb r0,[0x01A68C22 + ch]          ; re-test the ISR flag
0x571C48  bne 0x571C08                       ; loop
```

* The flag `0x01A68C22 + ch` has exactly six references: the two ADC ISR stubs
  (`0xBD8EDE`/`0xBD8EEC` build the address, `0xBD8EE2` writes the `1` for ch0,
  `0xBD8EF0 strb r1,[r0,#1]` for ch1), and three in `pbl_adc_open`
  (`0x571BE0` clears it, `0x571BEC`/`0x571C44` re-read it). **The only writer of `1` is
  the ADC interrupt handler** [O].
* The handler table is `0x00E7ECE8` = `{0x00BD8ED9, 0x00BD8EE7, 0x00574BC5, ...}`; the
  per-channel INTIDs passed to `ena_int` come from `0x00571C90` = `0x000001C4` and
  `0x00571C94` = `0x000001C5` (`0x571B90 adr r0,#0xfc` → `0x571C90`; `0x571B92 ldr.w sl,[r0,r4,lsl #2]`;
  `0x571B98 blx 0x5D8C0C`), i.e. **INTID 452 (ch0) and 453 (ch1)** [O]. The close path
  `0x5726E0` disables the same two (`0x572710 mov.w r0,#0x1c4`, `0x572722 movw r0,#0x1c5`,
  `dis_int` at `0x5D8B90`) [O].
* The callback that produces samples is `0x00BD8F3E` (installed as `0xBD8F3F` by
  `pbl_adc_set_func(0, 0xfff, 0xBD8F3F)`): it reads 12 values
  (`0xBD8F50 bl 0xBD8CF0(ch, i)`), stores them to `0x016AE488`, then signals semaphore
  `0x00720205` (`0xBD8F6A movw #0x205 / movt #0x72` + `b.w 0x557294`) [O].
* The per-iteration message goes to qid `0x00910041` (`0x571BF8 movw sl,#0x41 /
  0x571C04 movt sl,#0x91`) via `osal_snd_sync_direct` (`FUN_00558f38`, which masks the id
  to its low 16 bits `0x0041` for the object lookup). Its ownership is **[U]**: the value
  has bit31+bit28 set (the E9212 host-forward pattern) yet resolves to local object
  `0x0041`, and no consumer for it was identified in this pass. It is therefore *not*
  cited as either a local or an AP wait.
* The busy/ready bit that `pbl_adc_set_func` polls is `0xF1040010` bit0
  (`FUN_00bd8ba0`: `return *(ushort*)(0xF1040010 + ch*0x1000) & 1;`) with 10 retries and a
  short delay (`FUN_00571ef4` + `FUN_00bd1726`), and 0 means ready (E9219 §2) [O].
  Every helper computes `0xF1040000 + (ch << 12) + off` (`FUN_00bd8aae`:
  `*(ushort*)(&DAT_f1040048 + ch*0x1000)`), so **ch1 is `0xF1041000`, not the `0xF1050000`
  quoted in E9219 §2**; the fuller register record is
  [9234-a6700-cp-stream-link.md](9234-a6700-cp-stream-link.md) §4.1-4.2. The machine owner has
  since corrected `cp-adc1` to `0xF1041000` (E9224; `sony-a6700-cp.c`); `0xF1050000` is
  not a firmware page [O].

**The exclusive lock.** The ADC path's blocking mutex primitive is the per-channel
semaphore at `0x00E7ECE0[ch]`:

| Function | Instructions | Operation |
| --- | --- | --- |
| `FUN_00571d10` | `0x571D22 movw r0,#0xece0` / `0x571D2A movt r0,#0xe7`; `0x571D26 mov.w r1,#-1`; `0x571D2E ldr.w r4,[r0,r4,lsl #2]`; `0x571D34 bl 0x557028` | `osal_wai_sem(sem, 0xFFFFFFFF)` — **wait forever**; error string `[ADC_DEBUG]: %s : osal_wai_sem` with tag `BGN_EXCLUSIVE` (`0x00571D7C`) |
| `FUN_00571d8c` | `0x571D9E movw r0,#0xece0` / `0x571DA6 movt r0,#0xe7`; `0x571DAC bl 0x557294` | `osal_sig_sem(sem)` — tag `END_EXCLUSIVE` (`0x00571DF4`) |

Both entry points first call `0x5E62B4` and return without touching the semaphore when it
reports a non-zero state (`0x571D1A blx 0x5E62B4; 0x571D1E cbz r0, ...`), i.e. the lock is
skipped for a caller that is not in task context — worth remembering because an ISR path
into `pbl_adc_set_*` cannot be the thing that parks [O/I].

`pbl_adc_open` takes the lock at `0x571AF8 bl 0x571D10`, marks the channel open at
`0x571B28 movs r0,#1; 0x571B2A strb.w r0,[0x1A68C20+ch]`, and **releases it immediately**
at `0x571B30 bl 0x571D8C`; the handler store and the retry loop above then run unlocked.
Each `pbl_adc_set_*` helper takes and releases the same lock around its register writes
[O]. This is a CP-local semaphore — no message and no AP side is involved — so a parking
in `osal_wai_sem` is neither a device poll nor an AP wait; it is a lock that the same init
sequence should have released (with `0x00BD8C5C` pre-signalling any sem whose count is 1).

**Measured state.** `cp-run-059-adc-init-cells` (10 s) reads
`0x019CC650..0x019CC668` = `{0x00BD8ED9, 0, 1, 1, 0x01D09140, 0x01D09180, 1}` and
`0x011A7AF8 = 2`; `0x19CC654 = 0` proves ch1's open never ran, and `0x19CC658 = 1`
proves the ch0 failure path (`0x5725F6 movw #0xc658 / 0x5725FA movt #0x19c /
0x5725FE movs r1,#0; 0x572600 str r1,[r0]`) was **not** taken. The device page
`0xF1040000` reads `+00=1, +04=1, +08=1, +0C=0x0110` (E9220 working note). Those two ones
are written *inside* `pbl_adc_open`: `+0x04` bit0 by `FUN_00bd8b7e` at `0x571BE2`
(`[0xF1040004] |= 1`) and `+0x08` bits[1:0] by `FUN_00bd8a76` at `0x571BD2`
(mode 1), so the open ran at least to `0x571BE2` — past the lock (`0x571AF8`), past the
handler store (`0x571B7C`) and past the unlock (`0x571B30`) [O].

**Where it is parked.** The guest data now fixes the function: the init task is inside
`pbl_adc_open(0)` (setup `0x571BF4..0x571C04`, loop body `0x571C08..0x571C48`), and the
loop is not spinning. The argument uses only recorded values, so it does not depend on
`CNTFRQ`:

| Observation | Source | Consequence |
| --- | --- | --- |
| `0x1A68C20 = 1` (ch0 open flag) | new receipt `cp-run-060-adc-open-flags` (`adcflags.bin` = `01 00 00 00 00 00 00 00`) | the flag set at `0x571B2A` is still there; the timeout path that clears it (`0x571C86`) did not run |
| `0x1A68C22 = 0` | same dump | the ISR flag is clear, so the loop did not exit through the success branch either |
| `adc0 +0x44 = 1` | `cp-run-051`/`052` `dev-adc0.bin` | the last write to `+0x44` is `0x571BAC` (value 1); the loop-exit `FUN_00bd8c02(ch,0)` at `0x571C7C` did not run |
| `adc0 +0x48 = 0`, `+0x4C = 1`, `+0x50 = 2` | same dumps | `+0x48` would be `2` if `set_clkctl` (`0x571FDC` → `0x572044`) had run, so `pbl_adc_set_ch` never left `pbl_adc_open`; `+0x4C = 1` and `+0x50 = 2` are open's own `0x571B8C`/`0x571BC2` writes |
| `adc0 +0x04 bit0 = 1`, `+0x08 = 1` | same dumps | open's loop setup (`0x571BE2`, `0x571BD2`) executed |
| all cores idle in every PC sample | `cp-run-043`/`048` `pc_samples` | the loop is not being re-entered at full speed |

Either `CNTPCT` advances — then the `0x3E8` (1000-unit) compare at `0x571C14`/`0x571C1C`
would have taken the timeout branch, clearing `0x1A68C20` and `0x19CC658`, which the cells
contradict — or it does not advance, and the loop is a busy spin, which the PC samples
contradict. So the task is **parked inside one iteration**, and the only call in the loop
body that can park is `0x571C38 bl 0x558F38` (`osal_snd_sync_direct(0x00910041, msg[0x28])`)
[O for the values, I for the park].

That reframes the frontier: the ADC boundary is not "the ADC conversion needs a model"
alone; the init task is stuck on the message it sends to qid `0x00910041` on every retry.
Both ends have to be understood — the ISR for INTID 452 (which would end the loop the
intended way) and the owner of `0x00910041` (which currently absorbs the task) — and
neither may be replaced by forcing `0x1A68C22` to 1.

## 6. The AP-link wait objects (`snd_init_done`, INTID 290/289, INTID 403)

`0x19CA570` (`snd_init_done`, CP DRAM `[0, 0x10000000)`, `sony-a6700-cp.c:94`) has two
writers, one setting it and one clearing it [O]:

```
FUN_00560654 (0x560654)  — set
  if (DAT_019ca570 == 0) {
    DAT_019ca570 = 1;
    FUN_00bd2d58(0x016adf84);  FUN_00bd2d58(0x016ae024);   /* release two wait objects */
    FUN_005f8be8("PCIeIF Trigger from other chip");        /* string 0x0056068c */
  }

0xBD295C (leaf of FUN_00bd2822)  — clear
  movw r0,#0xa570 ; movt r0,#0x19c ; movs r1,#0 ; strb r1,[r0] ; bx lr
```

Two further sites (`0x560184`, `0x560562`, both `movw r4,#0xa570`) build the same address
inside the pcie-if receive path; whether they read or write was not resolved and is [U].

Two paths reach it [O]:

| Path | Instructions | Notes |
| --- | --- | --- |
| **P17.2 at init** | `0x55E8F0 movs r0,#0x11; 0x55E8F2 movs r1,#2; 0x55E8F4 bl 0xBDB09A; 0x55E8F8 cmp r0,#1; 0x55E8FC bl 0x560654` | `gpio_get_data_bit(17, 2)`; in the standalone machine the GPIO inputs reset low and nothing drives them (`sony-a6700-cp.c:576-583`), so the read is `0` and the call is skipped [O for the code, I for the machine behaviour] |
| **INTID 290** | `0xBD2330 push {r7,lr}; 0xBD2334 bl 0x560654; 0xBD233A bl 0xBD27D2(0); tail 0x5606AC` | registered as `pcie_rc_int_lo` by `FUN_0055f360` at `0x55F360`: `clear_pending(0x122)` (`0x603184`), entry `{0x122, 0xBD2331, "pcie_rc_int_lo"}` → `FUN_00bd2e16` |

The other two numbers in the premise need separating:

* **INTID 289** is the *hi* channel: `FUN_0055f360`'s second entry is
  `{0x121, 0xBD2349, "pcie_rc_int_hi"}` (`0x00FCF6xx` family names `PCIEIF_INT_IN1_INT`
  at `0x00FCF665`, `PCIEIF_INT_IN0_INT` at `0x00FCF678`). Its handler
  `0x00BD2348` calls `rcv_int(1)` (`0xBD27D2`) and `0x5606AC`; `0x5606AC` tests
  `0x019CA550` and, on the first ready channel, sends a `0xd0000`-class message and logs
  `pcieif_blog_ready`. **It does not write `0x19CA570`** [O], so the gate is "P17.2 or
  INTID 290", not 289.
* **INTID 403** is the PCIe DMAC, with two independent static identifications [O]:
  the driver config at `0x011A7428` = `0x00000193` immediately followed by
  `0x011A742C` = `0xF6780000` (the DMAC base) and `0x011A7430` = `0xF11C0000` (PCIe PHY),
  loaded by `0x561354 ldr.w r3,[r8,#0x190]` (`r8 = 0x011A729C`) and enabled at
  `0x5613BE ldr.w r0,[r8,#0x18c]` → `0x5613C2 blx 0x5D8C0C`; and the boot table at
  `0x00E8C288` = `0x00000193` with handler `0x00E8C290` = `0x00560D11`.
  The machine's own comment records the line as unwired (`sony-a6700-cp.c:570`).

The static CP interrupt-registration table is worth recording once because it makes all
three rows checkable in one place. Entries are `0x1C` bytes with `+0x0C = INTID` and
`+0x14 = handler` (Thumb), starting at `0x00E8C1F0`:

| Entry | INTID | Handler | Name from the runtime registration |
| --- | --- | --- | --- |
| `0x00E8C244` | `0x122` = 290 | `0x00BD2331` | `pcie_rc_int_lo` |
| `0x00E8C260` | `0x121` = 289 | `0x00BD2349` | `pcie_rc_int_hi` |
| `0x00E8C27C` | `0x193` = 403 | `0x00560D11` | PCIe DMAC ISR (E9219 §2) |
| `0x00E8C228`, `0x00E8C20C`, `0x00E8C1F4` | `0xC5`, `0xC6`, `0xA0` | `0xBC7371`, `0xBC72AB`, `0xBC7525` | not examined here |

## 7. `0x8F013A`/`0x8F0139` and `0x9281074E`/`0x912503D0`: a correction

The distinction "CP-local log/ulogio ids vs dynamic AP-side ids" is right about ownership
but wrong about where the constants live.

**CP-local (top nibble `0x8`, i.e. bit31 set and bits 28..30 clear — the pattern E9212
records as *not* forwarded to the other chip):**

* `0x8F013A` — the boot-time log queue. The `tsk_init` logger builds it at
  `0x1536BA movw sb,#0x13a / 0x1536CA movt sb,#0x8f` and sends a 0x34-byte message at
  `0x1536D6 bl 0x559190` (`osal_valloc_msg_wait`), with type `9` at `[msg]` and the
  `E/M/B` level character selected at `0x1536E8..0x1536F8`. 218 `movw/movt` references
  in the image.
* `0x8F0139` — the ulogio queue: 27 references, including the ulogio init at
  `0x0055CD60` (`[ulogio] ulogio_init` strings at `0x0055A640..`) and the ADC notify
  path `0xBD8EFA movw r4,#0x139 / 0xBD8F04 movt r4,#0x8f` → `0xBD8F0A bl 0x559190`
  with type `0x0E`.

**AP-owned ids, but present in the CP image as constants:**

* `0x9281074E` — 4 immediate sites: `0x00165532` (the `[AppSequencer]`/
  `CpOsdTransSetCpWidgetInfo` sender, `0x1655BC/0x1655F0` strings), `0x0056D736` and
  `0x0056D868` (`OsdTransferMsgCtrl.cpp`, `0x56D7B0`; `do_proc` at `0x56D968`), and
  `0x00BD8946`. Top nibble `0x9` → forwarded to the other chip (E9212) [O].
* `0x912503D0` — 2 immediate sites: `0x00400AAE` (`LIF: Mount_tsk_ReceiveUipcAsyncMsg`,
  strings `0x400B04..0x400C38`; `osal_rcv_msg_tmo(0x912503D0, &msg, -1)` per E9213 §3)
  and `0x00400BD2`. Top nibble `0x9` → forwarded to the other chip (E9212) [O].

So these two are **AP-side queues that the CP explicitly addresses**, and the CP is a
client (and, per E9216/F12 and E9213/F09, the producer of the replies those AP tasks
wait for). They are *not* "dynamic values that never appear in cpapp"; they are hardcoded
peer queue ids whose AP-side registration is dynamic. A word scan of `cpapp-b.bin`,
`im.elf`, `libosal_uipc.so` and `appFw.so` finds none of them as a little-endian word,
which is consistent with `movw/movt` construction and with the ids being assembled at
runtime on the AP side only [O for the scan, I for the AP attribution, which rests on
E9213/E9216].

For the plateau this matters because: the ADC blocker (§5) is **not** one of these queues.
Its flag is written only by a CP ISR for INTID 452/453, and its lock is the CP-local
semaphore `0x007201DE`; its loop kick goes to qid `0x00910041`, whose ownership is still
[U]. Treating the plateau as an AP-message wait would be a category error.

## 8. Rule: device poll vs AP message wait

Apply the checks in this order to any "the guest is stuck" observation. The first row that
matches decides what evidence would legitimately unblock it.

| # | Check | If it matches | Legitimate unblock | What is *not* allowed |
| --- | --- | --- | --- | --- |
| 0 | Is the sampled PC in `FUN_005e9488` (`0x5E9488..0x5E9527`), `FUN_0060234c` (`0x60234C..0x60248B`), `FUN_006252d4` (`0x6252D4`) or `FUN_00602f7c`/`FUN_00602f48`? | the sample shows idle/IRQ/counter/mask activity only | find the real waiter from its data (see 2/3) | calling these PCs "the wait" |
| 1 | Does the flag the loop re-reads have a writer that is an ISR registered by `ena_int(<INTID>)`, where `<INTID>` is in `0x00571C90`-style tables or `ena_int` immediates? | **device poll** | a device/interrupt model for that INTID (or, for a bounded poll, its documented timeout) | writing the flag byte; injecting a queue message |
| 2 | Is the gate a receive on a host-routed id — bit31 and any of bits 28..30 set (E9212), e.g. `0x9281074E`/`0x912503D0` — or is the wait an `osal_rcv_msg_tmo` on such an id? | **AP message wait** | a transport/link model plus a decoded sender contract, opt-in and fail-closed | flipping the flag; acking an undecoded request (H11) |
| 3 | Does the loop read an MMIO register that only hardware sets, with no timeout? | **device poll, unbounded** | the register's producer contract (E9219 §3 is the model for how to write one) | plain storage that "returns ready", unless the real reset value is 0 and the code treats 0 as ready |
| 4 | Is the wait an `osal_wai_sem`/`osal_rcv_msg_tmo` **on a CP-local object** with timeout `-1` (e.g. `0x00E7ECE0[ch]`, "BGN_EXCLUSIVE")? | **lock wait** | show which path releases it (`FUN_00571d8c`, "END_EXCLUSIVE"); if the release is lost on an error path, document that path as the contract | re-initialising the semaphore to "success", or deleting the take |
| 5 | None of the above | [U] | a bounded probe that stops with PC and arguments (E9211: observer-free) | claiming a cause |

Two corollaries from this pass:

* A plateau in the *idle loop* is not a wait at all; a blocked task always parks, so the
  idle loop is where a blocked task's CPU goes. Absence of a PC in the waiting function is
  expected, not evidence against a wait.
* The ADC case shows three different objects in one path: an ISR-written flag (device
  poll), a per-iteration OSAL message and a per-channel semaphore. The flag is the gate,
  the message is a kick that now absorbs the task (§5), the semaphore is a lock. Chopping
  any of them in isolation changes behaviour without documenting a contract.

## 9. Wait map

| Wait object | Address | Waiter | Producer | Gates boot? | Evidence |
| --- | --- | --- | --- | --- | --- |
| ADC ch0 completion flag | `0x01A68C22` byte, set by ISR | `pbl_adc_open(0)` loop `0x571C08..0x571C48` inside `pbl_adc_set_ch(0)` `0x57255C`, called from `0x00BD8FB8` | ADC ISR `0x00BD8ED9` (INTID 452: `0x571B92 ldr.w sl,[0x00571C90+r4*4]`, `0x571B98 blx 0x5D8C0C`) | **yes** — `0x0095` never logged; `0x19CC654 = 0` | [O] §3,§5; `cp-run-042`, `cp-run-059` |
| ADC exclusive lock ch0 | sem `0x007201DE` (`0x00E7ECE0[0]`) | `osal_wai_sem(sem,-1)` at `0x571AF8` and at each `pbl_adc_set_*` entry (`FUN_00571d10`) | released by `FUN_00571d8c` (`osal_sig_sem`); pre-signalled by `0x00BD8C5C` if count is 1 | not the park — open's take at `0x571AF8` succeeded | [O] §5 |
| ADC exclusive lock ch1 | sem `0x007204C4` (`0x00E7ECE0[1]`) | not reached | same | not reached | [O] §5 |
| ADC ch1 completion flag | `0x01A68C23` byte | `pbl_adc_open(1)` (not reached) | ADC ISR `0x00BD8EE7` (INTID 453, `0x00571C94`) | not reached | [O] §5 |
| ADC sample callback | `0x00BD8F3E` (installed `0xBD8F3F`) → signals sem `0x00720205` | ADC driver | 12 calls to `FUN_00BD8CF0` then `osal_sig_sem` | indirect (ch1/close path) | [O] §5 |
| ADC retry kick | `osal_snd_sync_direct(0x00910041, msg[0x28])` | `pbl_adc_open` loop `0x571C38` | qid ownership `[U]` (bit31+bit28 set; local object id `0x0041`; no consumer found) | **yes** — the parked call (§5) | [O] for the call; [I] for the park; [U] for the owner |
| ADC queue callbacks | `0x00720018`→cell `0x019CC660`→handler `0xBD90FB`; `0x90720835`→cell `0x019CC664`→handler `0x572419` | none in the observed path | registered by `0x00BD8FB8`; senders `[U]` (`0x00720018` has 9 movw/movt sites, `0x90720835` has one other at `0x572704`) | no | [O] §4 |
| `adc` named callback | name `0x0056E2FC` `"adc"`, callback `0x011A75EC` → `0x00F20A41`, registry `0x016E5C34/5C38/5D38` | reader: heuristic function start `0x001A6D38` (movw/movt references to all three cells; not a defined Ghidra function) | `FUN_0067AAD8` at `0x56E2EC` | no observed | [O] §4 |
| `snd_init_done` byte | `0x019CA570` | two wait objects released at `0x00BD2D58(0x016ADF84)` / `(0x016AE024)` (identity of the waiters `[U]`) | `FUN_00560654`: P17.2 read at `0x55E8F4`, or INTID 290 handler `0xBD2331` | no (boot reaches INIT2) | [O] §6 |
| GPIO P17.2 | read `gpio_get_data_bit(17,2)` at `0x55E8F4` | pcie-if init `0x55E8B0` | external pin; machine drives nothing (`sony-a6700-cp.c:576-583`) | no | [O] code, [I] machine |
| INTID 290 `pcie_rc_int_lo` | GIC INTID 290 | `0xBD2331` → `0x560654` | AP doorbell over PCIe | no | [O] §6 |
| INTID 289 `pcie_rc_int_hi` | GIC INTID 289 | `0xBD2349` → `rcv_int(1)` → `0x5606AC` | AP doorbell over PCIe | no | [O] §6 |
| INTID 403 PCIe DMAC | GIC INTID 403 | `0x00560D11` | DMAC completion; machine leaves 403 unwired | no | [O] §6, `sony-a6700-cp.c:570` |
| CP task log queue | `0x8F013A` | log consumer task (`[U]` which) | `0x001536B0` (`0x1536D6`), 218 sites | no | [O] §7 |
| CP ulogio queue | `0x8F0139` | ulogio listener (name string `__ulogio_listener_thread_entry` at `0x0055BC18`) | 27 sites incl. ADC notify `0xBD8F0A` | no | [O] §7 |
| AP queue `0x9281074E` | AP side (av-cam `OsdTransferMsgCtrl`, cmd `0x2001`) | AP av-cam task (E9216/F12) | CP: `0x165532`, `0x56D736`, `0x56D868`, `0xBD8946` | no (AP plateaus later) | [O] §7, E9216 |
| AP queue `0x912503D0` | AP side (updater `udtr_ufp_exit`, cmd 4) | AP updater (E9213/F09) | CP: `0x400AAE`, `0x400BD2` | no | [O] §7, E9213 |
| queue `0x007302F0` (call `0x0095`) | `0xBDA5E6` → `osal_reg_sync_msg_queue_cb(0x007302F0, &0x019CC788, 0xBDA605)`; unregister at `0xBDA61C` | not reached | `[U]` | would run after the ADC return | [O] §3 |

No row claims a producer that is not named by a function or an E-ID; every `[U]` cell
(consumer, ownership or parking point) is marked as unknown rather than filled in.

## 10. Next probes

**Static (no QEMU; Ghidra 8089 + capstone), in this order:**

1. `0x00558884` — `osal_reg_sync_msg_queue_cb`. The remaining question is not the
   registration (decoded, §4) but whether anything ever *sends* to `0x00720018` or
   `0x90720835`: enumerate the movw/movt sites (`cp_image_index query xref 0x00720018` →
   9 sites, `query xref 0x90720835` → `0x572704`, in the ADC close/teardown `0x5726E0`)
   and classify each as send, unregister or unrelated object of the same low 16 bits.
2. `0x0057209C` — `pbl_adc_set_repeat`. Decoded here: it validates `ch < 2` and
   `1 <= param <= 0xF`, refuses when the channel is not open (`0x1A68C20 + ch` is 0,
   returning `0xFFFFFFFE`), checks `acl_adc` busy via `FUN_00BD8BA0` (`0xF1040010` bit0)
   and writes the repeat count with `FUN_00BD8AD6` (`0xF104004C` bits[3:0], mirror in
   `0x019CC64C`). Open sub-question: whether the busy check can *return* rather than park,
   i.e. whether `pbl_adc_set_repeat` is a pure error path when `+0x10` bit0 is 1.
3. `0x571AEC`/`0x571D10`/`0x571D8C` — the per-channel semaphore. The lock is *not* the
   park (open took it at `0x571AF8` and released it at `0x571B30`), but confirm the
   take/release pairing on every error path anyway, then concentrate on the real
   question: **who owns `0x00910041`?** Scan `movw #0x41 / movt #0x91` and classify each
   site; a `osal_reg_sync_msg_queue_cb`/`osal_reg_public` registration for object `0x0041`
   in the boot path would show which task drains it and why the send at `0x571C38` parks.
4. `0x001A6D38` — the reader of the `adc` registry. What it does with a
   `{name, callback}` entry decides whether `"adc"` ever runs as a task, i.e. whether the
   `0x0095` handler's registration would matter.

**Runtime.** `cp-run-060-adc-open-flags` already exists and answers the flag question
(`0x1A68C20..0x1A68C27` = `01 00 00 00 00 00 00 00`, §5). What remains is the state of the
object behind `0x00910041` and of the ADC lock. Run the dumps below in the next free
`cp-run-07x` directory, one dump per run, three runs so the same cells are read at three
times (the directory names below are placeholders; `cp-run-051`..`071` are taken):

```sh
COMMON="--image artifacts/a6700-boot/cp-fw/cpapp-b.bin --mmio-stop on --cores 4 \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --dump-mem 0x1A68C20:0x20:adcflags \
  --dump-mem 0x19CC640:0x40:adccells \
  --dump-mem 0x011DF490:0x100:osaltab_sem \
  --dump-mem 0x011DF8D0:0x100:osaltab_msg \
  --dump-mem 0x19CA540:0x60:pcieflags \
  --dump-mem 0x16B30B8:8:counter \
  --dump-klog"
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-07X-init2-2s  $COMMON --dump-after 2
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-07X-init2-4s  $COMMON --dump-after 4
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-07X-init2-10s $COMMON --dump-after 10
```

`--dump-mem` is repeatable and requires `--dump-klog` (the harness sends HMP `quit` at the
end, so `exit_status 0` is the harness ending the run, not a guest success — E9218 §4).
Add `--hmp-sample --sample-interval 1` in a fourth run only if the samples are needed for
the same window; a stop claim still needs the dump runs to be observer-free (E9211).

What each dump settles:

* `0x1A68C20..0x1A68C3F`: the open/completion flags — already known from `cp-run-060`
  (`1,0,0,0`); repeating them at 2/4/10 s proves they do not move, i.e. that the task is
  parked rather than cycling through open();
* `0x19CC650..0x19CC66F`: whether ch1's handler cell ever becomes non-zero (it must not,
  per `cp-run-059`), and whether the two queue object pointers move;
* `0x011DF490:0x100` and `0x011DF8D0:0x100`: the two OSAL bucket tables
  (`FUN_00bcf0e2` indexes the first, `FUN_00bcf53a` the second). The pointer chain for
  the object behind `0x00910041` (bucket `(0x0041 & 0x7fff) >> 9 = 0`) and for sem
  `0x0201DE` starts here, so a second dump can follow it: count at `+8`, first waiter at
  `+0xC`, registered callback at `+0x14` (`FUN_00556f94` and `FUN_00558f38` read exactly
  those fields); a non-empty waiter list on object `0x0041` confirms the park;
* `0x19CA540..0x19CA59F`: `0x19CA550`/`0x19CA554` (pcie-if ready flags) and
  `0x19CA570` (`snd_init_done`) — all expected `0`;
* `0x16B30B8`: the free-running counter, to prove guest time advanced between dumps
  (the `cp-run-057`/`058` values were `0x00043576` / `0x0007C97B`).

A task-control-block dump is **not** in this list because the CP task table base is still
`[U]` (only the OSAL object tables `0x011DF490` and `0x011DF8D0` and the
`0x011DF380`-family locks were identified). The per-object route is available now:
`FUN_00bcf0e2(0x0205)` / `(0x0018)` / `(0x0835)` walk exactly the same bucket tables, so a
guest-memory walk of `0x011DF490` gives the queue/semaphore state without a TCB. Finding
the TCB table (a static probe of the scheduler between `0x5E9xxx` and `0x5EBxxx`) is the
prerequisite for the "which task is parked" question.

## 11. Limits and open issues

* The stock loader/Backup selection (F14, E9219 §5) is untouched here; every guest
  number above is from the E9218 constructed input.
* `0xBD8FB8`'s "group 0x20" BK4 read is not supported by the bytes read in this pass
  (§4). If a later pass produces the address, this record must be corrected.
* The two ADC queue ids' `[U]` consumers, the `[U]` ownership of `0x00910041` and the
  owner of the ADC callback are the gaps in the "gates boot" chain. The parking *function*
  is no longer one of them: the cells place it in `pbl_adc_open(0)`'s retry loop and only
  the send at `0x571C38` can park there (§5, [I]). All are reachable with the probes in
  §10; none needs a machine change to diagnose.
* The machine's device windows remain plain storage with no ADC conversion, DMAC,
  PCIe-link or GPIO input behaviour (`sony-a6700-cp.c:558-583, 616-627`). No statement in
  this record relies on those windows producing a status bit; that is precisely why the
  poll in §5 cannot complete.
* The only execution claims here ("the `0x0094` handler did not return",
  "`pbl_adc_set_ch(0)` did not return") rest on the observer-free boot-time dumps of
  `cp-run-042`/`047` and the `cp-run-059` cell dump, not on a gdb probe, so the E9211
  observer-free requirement is met.
