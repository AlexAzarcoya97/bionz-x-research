# E9220 - ILCE-6700 CP: the constructed init path reaches the `pbl_adc` init (`tsk_init` entry `0x94`) and idles; `0xF1041000` and `0xF4800000` are never touched

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only (observer-free runs; one
diagnostic with `mmio-stop=off`; HMP used read-only for PC samples and `pmemsave`), plus
capstone 5.0.7 and raw scans of `cpapp-b.bin`. No gdbstub, no stepping, no camera, USB,
SD or host `/dev/mem` access. Follows [E9218](9218-a6700-cp-unit-config-stream-and-init1-progress.md)
and [E9219](9219-a6700-cp-device-decode-and-backup-placement.md). Labels: **[O]** observed
in bytes, disassembly, guest memory or logs; **[I]** inference; **[A]** assumption (a chosen
value, not derived); **[U]** unknown.

The parallel static contract [docs/evidence/9234-a6700-cp-stream-link.md](9234-a6700-cp-stream-link.md)
(created 2026-11-30, no QEMU run of its own) decodes the same pages from the image. Where it
corrects E9219 it is cited below, and its §4.3 register table is cross-checked against the
measured dump in §5.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | constructed (E9218), 2,351,065 B, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 B (`0xABC4`), SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/cp-fw/tomco.txt` | 741 B, SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| QEMU binary | `~/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64`, SHA-256 `f3b2463a7a339f6b24d0e92229ca15fd730c0f9ed3a3fbfaa8a9ba284487f4a5` |

The QEMU hash is newer than E9218's `ec797782…` and E9219's `3f2c1b14…`. It is the build of
the current machine source (source mtime 00:23:40, binary 00:24:18) and its `strings`
contain the eight current region names: `cp-adc0`, `cp-adc1`, `cp-dev-f483`, `cp-dev-f484`,
`cp-dev-f485`, `cp-dev-f493`, `cp-hs`, `cp.unmapped` [O]. Run `cp-run-039` (E9218) stopped
at `0xF49300EC` on the older binary and these runs do not, which is consistent with the new
windows being present [O/I].

Receipts (`artifacts/a6700-boot/`, git-ignored; each directory holds `summary.json` with the
exact command, input SHAs and QEMU SHA):

| Run | Input / options | Verdict |
| --- | --- | --- |
| `cp-run-049-next-devices` | task command below, 14 s, dump at 10 s | `exited`, exit 0, no UNMAPPED |
| `cp-run-050-devices-diag` | `--mmio-stop off --hmp-sample --sample-interval 5 --dump-after 11`, 20 s | `exited`, exit 0, **0 UNMAPPED lines** |
| `cp-run-051-device-windows` | dumps adc0/adc1/hs/f483/f493 | `exited`, exit 0 |
| `cp-run-052-device-windows-all` | dumps all seven device windows | `exited`, exit 0 |
| `cp-run-053-init1-gate` | gate `0x019D7E0C`, `0x019D8058`, `0x019D805C`, `0x019D7BAC` | `exited`, exit 0 |
| `cp-run-054-init1-record-loop` | **mis-derived window** (`0x023B0EE0`); kept as a failed receipt | `exited`, exit 0 |
| `cp-run-055-record-loop-correct` | record table `0x022A32E0` (0x10000 B) | `exited`, exit 0 |
| `cp-run-056-plateau-30s` | 30 s, no HMP socket at all | `timeout` (killed), no UNMAPPED |
| `cp-run-057-post-config-globals` | `0x019D807C`, `0x016B30B8` | `exited`, exit 0 |
| `cp-run-058-plateau-25s` | 25 s dump, same globals | `exited`, exit 0 |
| `cp-run-059-adc-init-cells` | `0x019CC640` (0x40 B), `0x011A7AF0` (0x20 B) | `exited`, exit 0 |
| `cp-run-060-adc-open-flags` | `0x01A68C20` (8 B), ADC cells, `0xF1040000` (0x20 B) | `exited`, exit 0 |

## 2. The machine windows under test

The run-049 binary mapped `0xF1040000` (`cp-adc0`), `0xF1050000` (`cp-adc1`),
`0xF4830000`/`0xF4840000`/`0xF4850000` (`cp-dev-f483/4/5`), `0xF4930000`
(`cp-dev-f493`) at 4 KiB each and `0xF4800000` (`cp-hs`) at 64 KiB, all as plain stored
values [O]. The current source moves `cp-adc1` to `0xF1041000` (the firmware page) after
the correction below; run 049's `0xF1050000` window is historical. No ADC conversion,
link transfer, clock or reset is modelled; a poll on a hardware-set bit can spin [A]. The
two windows added after E9219 are `cp-adc1` and `cp-hs`.

**Address correction for `pbl_adc` channel 1** (E9219 §2 said `0xF1050000`): the helpers
compute `0xF1040000 + (ch << 12)`, so channel 1 is `0xF1041000`, and the image has no
reference in `0xF1050000..0xF1053FFF` [O, `docs/evidence/9234-a6700-cp-stream-link.md` §1.1, re-read in
`cpapp-b.bin` here: `0xBD8A78 lsls r0,r0,#0xc` then `0xBD8A7E movt r2,#0xf104`; the two ch1
diagnostics build the base as a literal — `0x56E708` calls `0xBD8AAE(1,0)` at `0x56E714` and
then loads `0xF1041048` (`movw r2,#0x1048` / `movt r2,#0xf104` at `0x56E718`/`0x56E722`,
`ldr` at `0x56E726`), and `0x56EB78` calls `0xBD8B4C(1,1)` at `0x56EB84` and loads
`0xF1041000` (`0x56EB88`/`0x56EB92`, `ldr` at `0x56EB96`)]. `0xF1041000` sits between
`cp-adc0` and the PBL timer; the run-049/052 binary did **not** map it, so a channel-1
access would have hit the fail-closed catch-all. The current source maps `cp-adc1` there
(4 KiB) and run 065 still sees no channel-1 access. The old `0xF1050000` window is a no-op
page; the firmware page is `0xF1041000`.

## 3. Run 049: exact command, no UNMAPPED

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-049-next-devices \
  --timeout 14 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x09A08E00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --dump-klog \
  --dump-mem 0x019D8070:4:registry --dump-mem 0x019D8074:8:cfg \
  --dump-mem 0x001A68F13:1:uartflag --dump-mem 0x019CC64C:4:adcshadow \
  --dump-after 10
```

Result `0; verdict exited; no UNMAPPED stop`; `exit_status` 0 is the HMP `quit` that
`--dump-klog` sends at 10 s, not a guest exit.

| Item | 049 | E9218/9219 reference |
| --- | --- | --- |
| registry `[0x019D8070]` | `0x025B6A68` | same |
| `[0x019D8074]` / `[0x019D8078]` | `0x09A08E00` / `0x0000ABC4` | same; cursor = file size, stream fully consumed |
| `0x001A68F13` (BK4 group `0x76`) | `0x00` | same; the `boot_init_dsp_drv_uart : BACKUP READ ERROR` line is expected |
| `0x019CC64C` | `0x00000001` | new: written by the `pbl_adc` helper family below |

`0x019CC64C` has ten `movw/movt` references, all inside `0x00BD8A34+0x58..0x1E0`
(`FUN_00BD8A34`, the `pbl_adc` helper span of E9219) [O].

The stderr of 049 is 269 `A6700GICDBG dist write` lines — the same multiset as
`cp-run-047` (a diff shows only reordering) and the same in the 30 s run [O]. The boottime
and klog string sets are identical to 042..048 [O].

## 4. Diagnostic 050: `mmio-stop=off` logs no unmapped access at all

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-050-devices-diag \
  --timeout 20 --mmio-stop off \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x09A08E00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --dump-klog \
  --dump-mem 0x019D8070:4:registry --dump-mem 0x019D8074:8:cfg \
  --dump-mem 0x001A68F13:1:uartflag --dump-mem 0x019CC64C:4:adcshadow \
  --dump-after 11 --hmp-sample --sample-interval 5
```

The other runs' exact commands are the `command` field of their `summary.json`.

`--mmio-stop off` turns the fail-closed stop into "log the first 64 distinct addresses and
return 0". The run produced **zero** `UNMAPPED` lines in 20 s (11 s of execution, then the
`--dump-after` quit), so there is no new address to report from this stage — not a masked
one, since the same input on the older machine (E9218 `cp-run-040`) logged further unmapped
addresses immediately [O].

PC samples (`info registers -a`, read-only HMP, ~5 s and ~10 s, third sample at the 11 s cap):

| Sample | core 0 | core 1 | core 2 | core 3 |
| --- | --- | --- | --- | --- |
| 1 | `0x005F7E08` | `0x005E94F8` | `0x005E94F8` | `0x001281FC` |
| 2 | `0x005E94F8` | `0x005E94F8` | `0x005E94F8` | `0x005E94F8` |
| 3 | `0x006252D8` | `0x005E94F8` | `0x005E94F8` | `0x005E94F8` |

LRs: sample 1 core 0 `0x00000000`, cores 1-3 `0x005E94F4`/`0x005E94F4`/`0x005E94FC`;
sample 2 all `0x005E94F4`; sample 3 core 0 `0x00608FC0`, cores 1-3 `0x005E94F4`.

New PCs relative to E9219 §6 (`0x005E94F8`, `0x00602F8C`, `0x006252D8`): `0x005F7E08` and
`0x001281FC`. Disassembly (capstone, ARM) [O]:

- `0x005E94DC..0x005E94F4`: `str r5,[r7]`; MPIDR read; per-core table index; `bl 0x5EA42C`;
  `wfi` — the per-core idle loop. `0x005E94F8` is its wake/check point.
- `0x005F7DE0..0x005F7E2C`: `dmb`; `dsb`; `sev`; APSR read-modify-write; `mrrc p15,0,r2,r3,c14`
  (CNTPCT); stores of a task time and two stack words — a context switch.
- `0x006252D8`: `mrrc p15,0,r0,r1,c14; bx lr` — a 64-bit physical-counter read helper.
  `0x00608FC0` (`subs/sbc` of two 64-bit values) is the elapsed-time comparison that calls it.
- `0x001281FC`: inside an exception-entry stub (`sub lr,lr,#4`; `stm sp,{r0..ip}`; `mrs apsr`;
  `mrs spsr`; mode save; `str lr,[r3],#4`), i.e. core 3 was delivering an interrupt, not
  faulting.

No sampled PC is in the exception monitor, and the samples change between 5 s and 11 s, so
the guest is executing (not frozen) and all cores are idle or in the scheduler [O/I].

## 5. The device windows: `adc0` and the three link instances are written, `adc1` and `hs` are not

Dumps at 10 s (`cp-run-052`; 051/052 agree, 059 repeats the ADC cells) [O]:

| Window | Non-zero bytes |
| --- | --- |
| `0xF1040000` (`cp-adc0`) | `+0x00 = 0x01`, `+0x04 = 0x01`, `+0x08 = 0x01`, `+0x0C = 0x0110`, `+0x44 = 0x01`, `+0x4C = 0x01`, `+0x50 = 0x02` |
| `0xF1050000` (the run-049 `cp-adc1`, 4096 B) | **none** — and this is not the firmware's ch1 page (that is `0xF1041000`, §2; the current source now maps it there) |
| `0xF4800000` (`cp-hs`, 65536 B) | **none** |
| `0xF4830000` | `+0xF8 = 0x03FF` |
| `0xF4840000` | `+0xF8 = 0x03FF` |
| `0xF4850000` | `+0xF8 = 0x03FF` |
| `0xF4930000` | `+0xE8 = 0x17`, `+0xEC = 0x01` |

These are the same writes E9218 §3 saw logged in `cp-run-040`, now with values. The ADC0 set
is exactly the register list of `docs/evidence/9234-a6700-cp-stream-link.md` §4.3 (`+0x00 = 1`,
`+0x04` start bit, `+0x08 = 1`, `+0x0C` bits 4 and 8 = `0x110`, `+0x44 = 1`, `+0x4C = 1`,
`+0x50 = 2`, with the `+0x48 = 0` write invisible because it writes zero) [O for both
independently; the agreement is a cross-check of the two decodes]. `0x3FF` in `+0xF8` of the
three instances is `0x795652`'s `+0xF8 = 0x3FF, +0x100 = 0` pair of the same document §3.1
[O]. No `+0x04` pending bitmap, no `+0xE0`/`+0xF4` active bitmap and no `+0x40+4*ch` source
address is non-zero, so no channel has a configured source [O for the values; I that this
is a "configured but idle" link state].

`0xF1041000` (the page the firmware would use for channel 1) cannot be dumped because it is
not mapped; the fail-closed catch-all would stop the run (`mmio-stop=on`) or log the address
(`mmio-stop=off`), and neither happened in any run, so channel 1's page was never touched
[O]. That is a stronger statement than the all-zero dump of the unused `0xF1050000` window.

`0xF4800000` is the base of the page that `docs/evidence/9234-a6700-cp-stream-link.md` §2 decodes: a
five-block lane/PHY register set at `+0x4100..+0x4230` (four identical lane blocks and one
control block) that only `0x2713F0`/`0x271738` write, reached from the `Init_MVS` task, and
never read for a decision (§2.9: zero test/branch on any `0xF4804xxx` load). That task's
labels (`Init_MVS`, `Init_TDL`, ...) appear in no `klog`, and no `0xF4804xxx` access appears
in any `cp-run-*/stderr.log` [O]. The 64 KiB dump is all zero, so no write by that library is
visible [O]. The page is therefore **not** a next boundary for the observed execution — the
E9219 guess that it would be the next UNMAPPED is refuted for the walked path — and it needs
no contract until `Init_MVS` is shown to run [I].

Method limit: plain storage reads back what was written, so an access that writes `0` is
indistinguishable from no access; "all zero" means "no non-zero state", not "no access" [O/I].

## 6. How far the init got: `tsk_init` stops at entry `0x94`

The `tomco` boottime log (`0xC0000`, 0x20000 B) is identical at 10 s (049) and 25 s (058)
except for the position of the `3: pcieif_blog_ready` line, and its last lines are [O]:

```
0:  UIN B  USER_TSK_INIT2
0:  2AC B  tsk_init begin
...
0:  2AC M  tsk_init call 0x0094
```

The string extraction covers the whole 128 KiB window, and `tsk_init end` (`0x00153640`)
appears nowhere in it, so the absence is a measurement, not a truncation [O]. The order is
not strict time order (the single `3:` line sits among `0:` lines), so the argument rests on
the missing strings, not on the position of the last line. The loop that emits the
markers is `0x00153354..0x001535AA`; each entry is `movs r0,#imm; bl 0x1535BC` (log) then
`bl <handler>` [O]:

| Entry | Handler | Entry | Handler |
| --- | --- | --- | --- |
| `0x30` | `0x00C036EA` | `0x91` | `0x00580EA4` (`boot_init_dsp_drv_uart`, E9219) |
| `0x40` | `0x00795804` | `0x94` | `0x00BD8FB8` |
| ... | ... | `0x95` | `0x00BDA5E6` |
| `0x93` | `0x00BDE390` | `0x96` | `0x00572E18(5)` |

The klog line `[UART_DEBUG]: boot_init_dsp_drv_uart : BACKUP READ ERROR` is entry `0x91`,
three entries before the last marker, so the two logs agree on the order [O/I].

`0x00BD8FB8` is the `pbl_adc` init. In order it: queries two ids from the table at
`0x00E7ECE0` and releases the ones that report state 1 (`0x00BD8C5C` → `0x00556F94` query /
`0x00557294` release); creates two objects through `0x00558884` (ids `0x00720018` and
`0x90720835`, handler arguments `0x00BD90FB` and `0x00572419`, out-pointers `0x019CC660` and
`0x019CC664` — the callee allocates, clears `0x20` bytes, stores a literal `0x00BCF7D5` at
`+8` and writes the object to its `r1` [O for the code, I that this is an OSAL object
creation]); reads four BK4 records (`0xBCCC92`, ids `0x00720004..0x00720007`); and has the
static call sites `0x00BD90E2` (`0x0057255C`, channel 0) and `0x00BD90EE` (`0x0057255C`,
channel 1) [O for the sites and the chain].

### 6.1 The config stage completed (the E9218 abort PC is passed)

At entry `0x30` the handler `0x00C036EA` calls `0x00C02F66`, which is [O]:

```
0xC02F6C  bl 0x00C01540      ; OSAL queue request 0x8F0139/0x8F013A (E9217)
0xC02F72  bl 0x00BFF0DC      ; config stage
0xC02F76  bl 0x00C02FA8
0xC02F7E  b  0x00C01708      ; tail continuation
```

`0x00BFF0DC` reaches `0x00C01B22` (config parse, registry install, record loop). Inside
`0x00C01B22` the parse at `0x00BFFA2E` returns 0, `0x00C02BEE` installs the registry, the
`0x00C01342` gate reads 0, and the 1023-iteration loop at `0x00C01C30..0x00C01C5C` runs [O
for the static sequence; I that it ran because of the table below]:

- gate `[0x019D7E0C] = 0` (so the `0xE84974` copy path at `0x00C01BE8` is not taken),
- `[0x019D8058] = 0x022A32E0` (the E9217 table base),
- `[0x019D805C..0x019D8068] = 0x022B32A0, 0x022B32A8, 0x022B32B0, 0x022B32B8`,
- `[0x019D7BAC] = 0x022B3AC0`,
- the table at `0x022A32E0` holds 1023 slots (`i = 0..0x3FE`) of `0xFFFFFFFF, 0xFFFFFFFF`
  then zeros; slot 1023 at `0x022B32A0` is the next structure and is unwritten.

The loop's end (`0x00C01C5E movs r0,#0`) therefore returned 0, and execution continued at
`0x00BFF1B0`: clears, `0x00C01352(2)`, `0x00C0283C(2)` (a registry scan for code 2; the table
holds no slot with that code, so the scan did not match and no slot was reserved), then
`0x00C02FA8` and the tail call to `0x00C01708` [I from the static sequence; O that the two
outputs of that sequence are written]:

| Cell | Value at 10 s | Written by |
| --- | --- | --- |
| `[0x019D807C]` | `0x01D08640` | output argument `r1` of `0x00C02FA8` |
| `[0x016B30B8]` | `0x00043576` (25 s: `0x0007C97B`) | `strd r0,r1,[r2]` in `0x00C01708` |

The value at `0x016B30B8` changes between 10 s and 25 s, so whatever writes it is periodic;
its meaning is [U]. `0x00C01352` contains the instruction `0x00C0135E ldr r0,[r1]` that was
the E9218 stock abort PC, so the constructed path executes that instruction normally [O for
the address; I for the call reaching it].

### 6.2 The frontier is the channel-0 open/wait loop

Cells of the ADC driver at 10 s (`cp-run-059`/`060`) [O]:

| Cell | Value |
| --- | --- |
| `0x019CC64C` | `0x00000001` |
| `0x019CC650` / `0x019CC654` | `0x00BD8ED9` / `0x00000000` |
| `0x019CC658` / `0x019CC65C` | `0x00000001` / `0x00000001` |
| `0x019CC660` / `0x019CC664` | `0x01D09140` / `0x01D09180` |
| `0x019CC668` | `0x00000001` |
| `0x011A7AF8` | `0x00000002` |
| `0x01A68C20` | `0x01` (byte 0 = ch0 "open", byte 2 = ch0 "complete" = **0**) |
| `0x01A68C21` / `0x01A68C23` | `0x00` / `0x00` (ch1 "open" / "complete") |

The path is `0x00BD90E2 bl 0x0057255C(0)` → `0x00571AEC(0)` (`docs/evidence/9234-a6700-cp-stream-link.md`
§4.1/§4.3): `0x571B0E` reads the "open" byte `[0x01A68C20]`, `0x571B2A` sets it, the
register writes of §5 run, `0x571BE0` clears the completion byte `[0x01A68C22]`, `0x571BE2`
writes the `+0x04` start bit, and `0x571BEC..0x571C4A` waits for either the completion byte
or a 999-unit elapsed timeout before returning to `0x0057255C` [O].

Three consequences, each replacing an earlier inference of mine:

1. `[0x01A68C20] = 1` at 10 s and `[0x01A68C22] = 0` mean `0x00571AEC(0)` has **not
   returned**: the timeout path clears the open byte at `0x571C86` [O for the instructions
   and the values; I for the reading].
2. Therefore `[0x019CC658] = 1` does **not** show that `0x0057255C` took its full path — the
   `0x57256A cbz r2` test is after the call that never returns. The register programming of
   §5 is done inside `0x00571AEC`, not by `0x0057255C` [O]. My §6.2 first reading (the
   `0x57255C` "full path") is withdrawn here.
3. Channel 1 was never opened or started: `[0x019CC65C] = 1` (its enable from BK4
   `0x00720007`), but `[0x01A68C21] = 0` and `0xF1041000` (the real ch1 page) was never
   accessed, so `0x00BD90EE` never reached `0x00571AEC(1)` [O].

The loop can only leave through the completion byte (a per-channel ISR writes it; no ADC
interrupt is modelled) or the 999-unit timeout. The timeout is measured with
`0x00BD16E0` → `0x005F976C`, which is `mrrc p15,0,r2,r3,c14` (the ARM generic physical
counter) shifted right by one, so the stamp is live in this machine [O for the code; I that
it advances]. The re-check happens only after the 1-tick OSAL sleep `0x00558F38`
(id `0x910041`, `0x571C1E..0x571C38`), and the guest is idle at every sample, so the
plausible blocker is that sleep never returning, not a missing ADC bit [I]. Which of the two
is true is the next measurement (§9); the one thing the data exclude is an ADC gate on the
channel-1 enable byte.



## 7. Progress point or harness quit

Both, and they are separable [O]:

- **Real execution progress.** The unit-config stream is consumed to `0xABC4`, the registry
  is installed, the 1023-slot table is filled, `USER_TSK_INIT1` has both its begin and end
  markers, and the `tsk_init` sequence that follows `USER_TSK_INIT2` has advanced from entry
  `0x10` to `0x94` with the ADC0 registers programmed. `0x00C0135E` no longer aborts.
- **A live, idle guest.** The 30 s observer-free run (`cp-run-056`, no HMP socket exists in
  that run) produced no UNMAPPED and ended only at the wall timeout; the 25 s dump still
  ends at the same marker. The PC samples show the idle loop, the scheduler and one
  interrupt entry, and a cell written by `0x00C01708` changes between 10 s and 25 s.
- **The 10-14 s runs end by harness `quit`.** `--dump-klog` sends HMP `quit`, so `exit_status
  0` in 049/051..055/057..059 is the harness, not a guest success. The timeout in 056 is
  likewise not a success.

No exception, no `UNMAPPED`, and no stall in the sense of a frozen vCPU: the machine sits in
the OS idle/scheduler with one task blocked inside the ADC init [I].

## 8. Limits

- The input is still the E9218 **constructed** pair (patched `Backup.bin` map-B record plus a
  preload at `0x09A08E00`). Nothing here measures the stock loader's choice; the volume
  inconsistency of E9219 §5 is unchanged.
- All seven windows are plain storage. `0xF1040000+0x04 = 1` is a set bit that the model never
  clears; whether any driver waits on it is [U]. No conversion, transfer or interrupt is
  produced.
- "All zero" cannot exclude a zero-valued write (§5).
- The blocked task's PC is not observable with `info registers`; only running CPUs are
  sampled, so the exact call that does not return inside `0x00571AEC` is inferred from the
  trail of cells, not seen.
- `0x00C01B22`, `0x00BFF0DC`, `0x00C02F66`, `0x00BD8FB8` and `0x0057255C` are function starts
  from capstone/raw indexing (no Ghidra function at several of them), and the `tsk_init`
  entry-to-handler mapping is read from the loop, not from symbols.
- 30 s is not proof that no device access happens later; it is proof that none was unmapped
  and none of the dumped cells changed within 30 s.
- `cp-run-054` dumped `0x023B0EE0` because the first arithmetic used the `+0xDC00` table of
  `0x00BFFA2E` instead of `[0x019D8058]`; it is kept as a failed receipt and is not used.

### 8.1 Backup generation: the next input should select block 1, not model a loader

[docs/evidence/9233-a6700-cp-backup-generation.md](9233-a6700-cp-backup-generation.md) (2026-11-30) shows that
the captured `Backup.bin` block 0 is a live write cycle whose `0xFA0182` record
`{0x110C4000, 4}` disagrees with the volume's own placement manifest (`\DmmCfg.bin` ->
`0x09A08E00` at file `0x14D3F8`), while block 1 is the self-consistent generation (group
`0x76` populated, `0xFA0191`/`0xFA0183` matching the manifest). cpapp installs map A from
block 0 and map B from block 1 unconditionally; there is no stock A/B selection rule, so the
map-B patch used in every run here is a constructed stand-in for selecting block 1 [O for the
block contents, I for the construction]. The next run should therefore be an **opt-in
`cp-backup-slot=b` (or `cp-placement`) input on the machine** — not a loader model and not
another preload [A for the option name; the run is the next receipt]. Nothing measured above
changes: every receipt here characterises the constructed block-0-patched input, and the
measurements must not be re-read as stock-generation behaviour.

## 9. Next boundary

1. **Address/PC:** the frontier is not the call site but the wait loop inside
   `0x00571AEC(0)`, `0x571BEC..0x571C4A`: `[0x01A68C20] = 1`, `[0x01A68C22] = 0` at 10 s show
   the open has not returned, and the loop's only exits are that completion byte (an ADC ISR,
   not modelled) or the 999-unit timeout. The timeout is re-checked only after the 1-tick
   OSAL sleep `0x00558F38` (id `0x910041`, site `0x571C38`), which is the first candidate to
   rule in or out: if it returns, the next suspect is the `0x00BD16E0` stamp path
   (`0x005F976C`, `mrrc p15,0,r2,r3,c14`). Channel 1 is never entered
   (`[0x01A68C21] = 0`, `0xF1041000` untouched).
2. **Cheapest next probe (no C change):** dump `0x019CC640:0x40`, `0x011A7AF0:0x20` and
   `0xF1040000:0x1000` at `--dump-after 1`, `2`, `3` to bracket when the ADC cells and the
   adc0 registers get their values; the earliest dump that already shows all of them is the
   stall window. A CPU PC read cannot show a blocked task.
3. **Register question to answer before modelling anything:** `0xF1040000+0x04` is written
   as a **start** bit by `0xBD8B7E` and the wait is on the RAM completion byte, not on a
   hardware bit (`docs/evidence/9234-a6700-cp-stream-link.md` §1.2/§4.5) [O]. A model must neither
   self-clear it nor assert completion, and none of the measured runs spins on it.
4. **Do not add `0xF4800000` behaviour.** It shows no non-zero state in any run; it has no
   code literal at all and only `0xF4804200` is referenced (by `0x00795A74`), so nothing
   there is even claimed to have executed. `0xF1050000` is not a firmware page; the current
   source maps `pbl_adc` channel 1 at `0xF1041000` (4 KiB), and run 065 confirms no access
   there (§2).
