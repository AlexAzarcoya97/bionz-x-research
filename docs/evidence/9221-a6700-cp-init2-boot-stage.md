# E9221 - ILCE-6700 CP: INIT2 is deterministically blocked inside the `tsk_init` entry-0x94 handler (`0x00BD8FB8`), not at a log or time artefact

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only. Four observer-free
runs (no HMP socket until the final `pmemsave`) and one HMP PC-sampling run; no
gdbstub, no stepping, no camera, USB, SD or host `/dev/mem` access. Follows
[E9220](9220-a6700-cp-next-device-boundary.md). Labels: **[O]** observed in bytes,
disassembly, guest memory or logs; **[I]** inference; **[A]** assumption; **[U]**
unknown.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | constructed (E9218), 2,351,065 B, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 B (`0xABC4`), SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/cp-fw/tomco.txt` | 741 B, SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| QEMU binary used (snapshot copy) | `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-cfa9639c`, SHA-256 `cfa9639cfc5306f78d878919a1629d4e61099cc861b0827cd272dbd2f4a1f1bb` |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` at probe start | SHA-256 `a9903535b2c4eb0038feb1d9235be8c84d80485869203b0cbc784c67742544f9` |

The host build was replaced by a concurrent agent while this probe was being
prepared (E9220 used `f3b2463a…`; the build at 00:43 is `cfa9639c…`). To make the
receipt identity-stable the binary was copied to the path above and the runs used
`QBIN=<copy>`; `summary.json` records that path and hash. The copy contains the
eight current device region names (`cp-adc0`, `cp-adc1`, `cp-dev-f483/4/5`,
`cp-dev-f493`, `cp-hs`) and `cp-loader-exec` [O]. The source file kept changing
during the session (`a9903535…` at 00:44, `27224a6a…` at 00:47), so
source-to-binary correspondence for the non-loader default path is **[U]**; the
runtime cell values below reproduce E9220 exactly, and the runs do not enable
`cp-loader`/`cp-loader-exec`.

Receipts (`artifacts/a6700-boot/`, git-ignored; each `summary.json` holds the
exact command, input SHAs and QEMU SHA):

| Run | Options | Dump | Verdict |
| --- | --- | --- | --- |
| `cp-run-051-tskinit94` | task command, HMP sampling every 5 s | 45 s | `exited` (harness HMP `quit`), no UNMAPPED, 9 PC samples |
| `cp-run-051b-tskinit94-nohmp` | `--no-hmp-sample`, same dumps + `0x019CC640:64` | 45 s | `exited` (harness `quit`), no UNMAPPED |
| `cp-run-051c-tskinit94-10s` | same as 051b | 10 s | `exited` (harness `quit`), no UNMAPPED |
| `cp-run-051d-tskinit94-blockcells` | `--no-hmp-sample`, ADC lock/status cells | 25 s | `exited` (harness `quit`), no UNMAPPED |
| `cp-run-051e-tskinit94-registry` | `--no-hmp-sample`, registry + ADC + per-core cells | 10 s | `exited` (harness `quit`), no UNMAPPED |

`exit_status 0` in every run is the `--dump-klog` HMP `quit`, not a guest exit. No
run produced an `UNMAPPED` line and `stop` is `null` in every `summary.json`; the
only stderr content is 269 `A6700GICDBG dist write` lines (same multiset as
E9220) [O].

## 2. The command, and the two corrections to the requested form

The requested string does not run as written. Both deviations are mechanical and
recorded here so the receipt stays auditable:

1. `--no-hmp-sample=false` is rejected by the runner's
   `argparse.BooleanOptionalAction` (`error: argument --hmp-sample/--no-hmp-sample:
   ignored explicit argument 'false'`, exit 2). The task states the intent ("Use
   `--hmp-sample`"), so `cp-run-051` used `--hmp-sample`. The observer-free runs
   used `--no-hmp-sample`.
2. `--dump-mem 0x019A79E3C:16:percpu_tcb` is outside the 32-bit guest (cp DRAM is
   `0x00000000..0x10000000`; E9218's own addresses are 8 hex digits). The per-core
   table literal is `0x01A79E3C`: the per-core idle entry reads it with
   `0x005E94E8 ldr r0,[pc,#0x220]` (literal at `0x005E9710` = `0x01A79E3C`) and
   indexes it with `and r1,r0,#0xf` of MPIDR (`0x005E94E0..0x005E94F0`) [O]. The
   dumps therefore use `0x01A79E3C:16`.

The requested string, for audit:

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-051-tskinit94 \
  --timeout 60 --sample-interval 5 --no-hmp-sample=false \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x09A08E00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --dump-klog --dump-mem 0x019A79E3C:16:percpu_tcb \
  --dump-mem 0x019CA570:8:snd_init_done \
  --dump-mem 0x016E5C34:4:boottime_count --dump-after 45
```

`cp-run-051` (exact command, from `summary.json`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-cfa9639c \
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-051-tskinit94 \
  --timeout 60 --sample-interval 5 --hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x09A08E00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --dump-klog \
  --dump-mem 0x01A79E3C:16:percpu_tcb \
  --dump-mem 0x019CA570:8:snd_init_done \
  --dump-mem 0x016E5C34:4:boottime_count \
  --dump-after 45
```

The other runs are the same with the option/dump differences in the table above
(`--no-hmp-sample`, other `--dump-mem` sets, other `--dump-after`/`--timeout`).
The runner's stall detector did **not** end `cp-run-051`: core 0's PC changed
between samples, so the "3 identical samples" fallback was not needed; the
observer-free runs were still made because E9211 requires one for a stop claim.

## 3. Boottime ring: the newest record is `tsk_init call 0x0094` at 10 s, 25 s and 45 s

`--dump-klog` saves the whole 128 KiB boottime window (`0xC0000`). The header
words are `+0x00 magic "WCUN"`, `+0x04 = 0x18`, `+0x08 = 0x0EB8`, `+0x0C =
0x1FFF8`, `+0x10 = 0x40`, `+0x14 = 0x34` [O]. Two roles are corroborated by the
bytes: `+0x14` is the record count (52 = the 52 extracted lines) and `+0x08` is
the write cursor (the 0x48-byte record ending there, `0x0EB8 - 0x48 = 0x0E70`,
is the `0x0094` line, and `0x18 + 52*0x48 = 0x0EB8`) [O for the bytes; I for the
two roles]. The cursor arithmetic was checked in `cp-run-051` (45 s),
`cp-run-051c` (10 s) and `cp-run-051d` (25 s); every run's last extracted line is
the `tsk_init call 0x0094` record [O]:

| Run | cursor | count | last record |
| --- | --- | --- | --- |
| `cp-run-051` (45 s) | `0x0EB8` | `0x34` = 52 | `0:  2AC M  tsk_init call 0x0094` |
| `cp-run-051c` (10 s) | `0x0EB8` | 52 | same |
| `cp-run-051d` (25 s) | `0x0EB8` | 52 | same |

The ring is 3768 B of 131064 B used (2.9 %), never wrapped or full, and the 52
records equal the 52 printable lines extracted [O]. So the `0x0094` tail is the
**newest record**, not a wrap/truncation artefact. Byte counts over the whole
window: `0x0095` = 0, `tsk_init end` = 0, `0x0094` = 1, `tsk_init call` = 10
(`0x10, 0x30, 0x40, 0x50, 0x60, 0x80, 0x91, 0x92, 0x93, 0x94`) in every run [O].

The klog window (`0xE0000`) is unchanged from E9218/E9220 and ends at
`uipc_log_thread> get_tid err=0, tid=184`; it contains no `[ADC_DEBUG]` line [O].
(The `2AC` in the record is the logger's constant field, not evidence of the real
thread id: `0x001536E4 mov.w r3,#0x2ac` in the record builder `0x001536B0` [O].)

## 4. PC and LR samples: a live, idle system, never at `0xBD8FB8`

`cp-run-051` samples (`info registers -a`, read-only HMP, about 5 s apart):

| # | core 0 PC | core 0 LR | cores 1-3 PC |
| --- | --- | --- | --- |
| 1 | `0x005E94F8` | `0x005E94F4` | `0x005E94F8` |
| 2 | `0x005E94F8` | `0x005E94F4` | `0x005E94F8` |
| 3 | `0x00128268` | `0x00108760` | `0x005E94F8` |
| 4 | `0x005EA310` | `0x005EA310` | `0x005E94F8` |
| 5 | `0x005E94F8` | `0x005E94F4` | `0x005E94F8` |
| 6 | `0x005E94FC` | `0x005E94F4` | `0x005E94F8` |
| 7 | `0x006251E4` | `0x00608AC4` | `0x005E94F8` |
| 8 | `0x005E94F8` | `0x005E94F4` | `0x005E94F8` |
| 9 | `0x00602F8C` | `0x005E9A98` | `0x005E94F8` |

Cores 1-3 never leave the per-core idle wake point (`0x005E94F8`, the `wfi`/wake
sequence at `0x005E94D8..0x005E94F8`, E9220 section 4) [O]. Core 0 cycles through
the same idle point, an exception/context-restore stub (`0x00128268`: ARM
`push {r0-r3,ip,lr}; bl; pop; msr cpsr; vldmia/vmsr fpexc/fpscr; mcr p15,c1`),
a 64-bit `subs/sbcs` arithmetic block (`0x005EA310`), the generic-timer control
code (`0x006251E4`: `mrc p15,0,r0,c14,c2,1`), a bitfield helper (`0x00602F8C`) and
a `now - base` helper (`0x005E9A98`) [O]. No sample is in the exception monitor
`0x001521FC`, in the ADC init span (`0x00BD8x..`, `0x0057xxxx`) or in `0xBD8FB8`;
the guest is executing, not frozen [O/I].

Method limit: `info registers -a` reports the CPUs' current context, not a
blocked task, so no sample can show the stuck task's PC (E9220 section 8) [O].

## 5. Memory cells

`cp-run-051e` (10 s), `cp-run-051b` (45 s), `cp-run-051c`/`051d` (10/25 s):

| Window | Value | Runs |
| --- | --- | --- |
| `0x019D8070` registry | `0x025B6A68` | 051e |
| `0x019D8074` / `0x019D8078` cfg | `0x09A08E00` / `0x0000ABC4` | 051e |
| `0x01A79E3C` per-core table (16 B) | `0x01A6A3A8, 0x01A6AC20, 0x01A6B498, 0x01A6BD10` | 051, 051b, 051c, 051e |
| `0x019CA570` `snd_init_done` (8 B) | `00000000 016ADF80` (flag byte 0) | 051, 051b, 051c, 051d, 051e |
| `0x016E5C34` `boottime_count` (4 B) | `0x00000006` | 051, 051b, 051c, 051d, 051e |
| `0x019CC640` ADC cells (64 B) | see below | 051b, 051c, 051e |
| `0x019CC650` ADC ids (8 B) | `0x00BD8ED9, 0x00000000` | 051d |
| `0x01A68C20` ADC in-use bytes | `01 00` | 051d, 051e |
| `0x01A68C22` ADC status bytes | `00 00` | 051d |
| `0x016ADC30` wait gate (16 B) | all zero | 051d |

ADC cells, identical at 10 s and 45 s [O]:

```
0x019CC640: 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00
0x019CC650: d9 8e bd 00 | 00 00 00 00 | 01 00 00 00 | 01 00 00 00
0x019CC660: 40 91 d0 01 | 80 91 d0 01 | 01 00 00 00 | 00 00 00 00
0x019CC670: all zero
```

These are exactly E9220 section 6.2 (`0x019CC64C = 1`, `0x019CC650 = 0x00BD8ED9`,
`0x019CC658/65C = 1`, `0x019CC660/664 = 0x01D09140/0x01D09180`,
`0x019CC668 = 1`, `0x011A7AF8 = 2` there), now measured at 45 s and with the
per-channel cells [O].

Interpretation of the new cells:

- The four per-core pointers are held in four 4-byte slots indexed by
  `MPIDR & 0xf` and are `0x878` apart in memory [O]; they are the pointers the
  idle entry passes to `0x005EA42C` for each core. Calling them TCBs is the
  task's label, not proven here **[I]**.
- `snd_init_done` is 0 at its flag byte in every run, including 45 s; the second
  word `0x016ADF80` is constant [O]. The meaning of the word is [U]; the flag's
  meaning is from `analysis/cp-link-static.md` **[I]**.
- `boottime_count = 6` is constant at 10 s, 25 s and 45 s, so it is **not** a
  monotonic message counter (the ring holds 52 records at the same time) [O]. The
  label is the task's; its writer is **[U]**.
- The in-use bytes at `0x01A68C20` are set to 1 at `0x00571B2A` when a channel
  enters `0x00571AEC` and are cleared only on that call's *error* path
  (`0x00571C86`); success keeps them 1 (`0x00571C82 beq` skips the clear) [O].
  `01 00` therefore means channel 0's `0x571AEC` completed **successfully** and
  channel 1's did not set its byte.

## 6. Why the stop is inside `0xBD8FB8` and not a log artefact

Static loop at `0x00153354..` (capstone, Thumb) [O]:

```
001533f8  movs r0,#0x94
001533fa  bl 0x1535bc        ; log "tsk_init call 0x0094"
001533fe  bl 0xbd8fb8        ; handler for entry 0x94 (pbl_adc init)
00153402  movs r0,#0x95
00153404  bl 0x1535bc        ; log "tsk_init call 0x0095" - never reached
00153408  bl 0xbda5e6        ; handler 0x95
```

Each entry number is logged **before** its handler is called, so a missing
`0x0095` record means the loop never resumed after entry `0x94`.

`0x00BD8FB8` calls the per-channel routine `0x0057255C` twice, gated by the two
config dwords [O]:

```
00bd90d0  ldr r1,[r5]        ; r5 = 0x019CC658
00bd90da  str r0,[r4]        ; r4 = 0x019CC65C <- BK4 byte
00bd90dc  cmp r1,#1
00bd90de  bne 0xbd90e8
00bd90e0  movs r0,#0
00bd90e2  bl 0x57255c        ; channel 0
00bd90e6  ldr r0,[r4]        ; 0x019CC65C
00bd90e8  cmp r0,#1
00bd90ea  bne 0xbd90f2
00bd90ec  movs r0,#1
00bd90ee  bl 0x57255c        ; channel 1
00bd90f2  bl 0x56e2ec
```

Runtime state ties the last record to this handler [O for the cells, I for the
step]:

1. Channel 0 ran its configuration: `0x019CC650 = 0x00BD8ED9` (written at
   `0x00571B78` inside `0x571AEC`), `0xF1040000` holds the programming values
   (E9220 section 5), `0x019CC658 = 1` (set at `0x00BD90B8`), in-use byte 0 = 1.
2. Channel 0's `0x571AEC` returned 0: in-use byte 0 = 1 (success keeps it), and
   the error path of `0x57255C` for channel 0 (`0x005725F6`) would have cleared
   `0x019CC658` to 0, which is still 1.
3. Channel 1 left no trace at its earliest observable steps: in-use byte 1 = 0
   (`0x00571B2A` would have set it), id word `0x019CC654 = 0` (`0x00571B78`
   would have written it), `0x019CC65C` is still 1 (channel 1's error path at
   `0x00572574` would clear it), and `0xF1050000` is all zero (E9220 section 5,
   same constructed input, previous binary; channel 1's programming would write
   it).
4. Therefore the channel-0 call at `0x00BD90E2` has not returned (or channel 1's
   call at `0x00BD90EE` is inside `0x571AEC`'s entry checks, before `0x571B2A`,
   which is still the same handler subtree). In both cases `0xBD8FB8` has not
   returned.

The log-failure alternative is contradicted independently: if only the logger had
failed, the handler would still return and channel 1 would be attempted within
microseconds, which the cells in step 3 exclude. The `0x0094` tail is therefore a
consequence of the handler not returning, not the cause of the missing `0x0095`.

Inside the channel-0 tail, the calls after `0x571AEC` are bounded [O]: `0x571FDC`
polls `0xBD8BA0` (bit 0 of `0xF1040000`, = 1) with at most ten 10-unit waits;
`0x571E7C`, `0x57209C` and `0x571E04` each read the same bit once and return
`-2`; `0x571EF4` polls at most ten 10-unit waits; `0x571D10` takes
(`0x557028`) and `0x571D8C` releases (`0x557294`) the per-channel object resolved
from the static id table at `0xE7ECE0`, both guarded by `0x5E62B4` [O]. With
`CNTFRQ = 2 MHz` (`sony-a6700-cp.c`) and `0xBD16E0 -> 0xC12C84` veneer ->
`0x5F976C` (`mrrc p15,0,r2,r3,c14; lsrs r1,r3,#1; rrx r0,r2`, a CNTPCT read
[O]), a 10-unit wait is about 10 us. `0x571AEC`'s own status wait is bounded at
1000 units (about 1 ms) and its timeout clears in-use byte 0 - which is still 1
[O/I]. The unbounded wait is therefore in a lock/object helper (`0x571D10` ->
`0x557028`) or an unmodelled service called from the channel-0 tail **[U]**; no
cell in this probe identifies which one.

## 7. Determinism

The same cells and the same 52-record ring tail are measured at 10 s
(`051c`, `051e`), 25 s (`051d`) and 45 s (`051`, `051b`) with no UNMAPPED and no
exception monitor PC [O]. Core 0 keeps executing idle/IRQ/timer code throughout
the 45 s run [O]. E9220's 25 s (`cp-run-058`) and 30 s no-socket
(`cp-run-056`) runs show the same marker on the previous binary, which is
consistent but not identity-matched to `cfa9639c…` **[I]**.

Conclusion: within the tested window the stop is deterministic and located in
the `tsk_init` entry-0x94 handler `0x00BD8FB8` (channel-0 subtree), not a log or
time artefact. A 45 s plateau is not proof that the wait can never complete.

## 8. Limits

- The blocked task's PC is not observable with `info registers -a`; only running
  CPUs are sampled [O]. The exact blocking callee is **[U]**.
- `0x571AEC`'s per-channel object at `0xE7ECE0 + 4*ch` is a static id table
  (`0x007201DE`, `0x007204C4`), not a runtime pointer [O]; the object that
  `0x557028` resolves is not identified.
- The QEMU source file changed under the probe (`a9903535…` -> `27224a6a…`); the
  binary copy is identity-stable but source correspondence is **[U]**. The default
  path does not enable the loader properties.
- All device windows remain plain storage; `0xF1040000 + 0x00` bit 0 = 1 is a
  value the model never clears and no completion interrupt is produced [O for the
  value, I that a driver could wait on it].
- `exit_status 0` is the harness `quit`; a timeout or HMP quit is not a guest
  success, and the 45 s plateau is a bound, not a proof of a permanent block.
- The input is still the E9218 constructed pair (patched map-B record plus the
  `DmmCfg.bin` preload); the stock loader path is unchanged **[A]**.

## 9. Next probe

1. Bracket the channel-0 tail at 1 s granularity with `--dump-after 1,2,3`: the
   earliest dump that shows in-use byte 0 = 1 and `0x019CC650 = 0x00BD8ED9`
   bounds when `0x571AEC` returned, and a dump that shows the same cells at 4 s
   and 45 s confirms the plateau start.
2. Resolve `0x557028` and `0x5E62B4` (the two calls inside `0x571D10`) statically:
   whether `0x557028` waits on an OSAL mutex/semaphore with an infinite timeout
   decides between a lock deadlock and a device wait.
3. If a lock candidate is found, dump its owner/state word (the pointer returned
   by `0x557028`) in one observer-free run; do not add a model or a forced
   release to advance execution.
