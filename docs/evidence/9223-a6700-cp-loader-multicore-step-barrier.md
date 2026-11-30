# E9223 - ILCE-6700 CP loader multi-core release and cpapp's four-slot boot-step barrier

Date: 2026-11-30. Offline QEMU 10.0.0 (`sony-a6700-cp`) only: no camera, USB, SD
or host `/dev/mem` access. Follows [E9222](9222-a6700-cp-loader-exec-pcie-and-eret.md)
and [../A6700_CP_LOADER_EXEC.md](../a6700-cp/A6700_CP_LOADER_EXEC.md). Labels: **[O]**
observed in bytes, disassembly, machine source or a recorded guest measurement;
**[I]** inference; **[A]** assumption (a chosen value, not derived); **[U]**
unknown.

## 1. Inputs

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/loader_spi.bin` | 39,184 B, SHA-256 `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` |
| `artifacts/a6700-boot/cp-fw/MIS.bin` | 119,296 B, SHA-256 `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` (eret target) | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin` | 384 B, SHA-256 `752c323149fa7259a9a00c2251f68d313164c645000108f72d78e9ca89d857c8` [A] |
| `artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin` | 8 B, SHA-256 `933093817ce63fc153225392cd4945cf5abf60be955e612b2bfb22eecae0a534` [A] |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | 2,351,065 B, SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` [A] |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | 43,972 B, SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `artifacts/a6700-boot/cp-fw/tomco.txt` | 741 B, SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| QEMU after this change | 33,915,728 B, SHA-256 `153f6f04da674289d133dd6abe4d8b96e18857f983e028babe656bfa9ca9acd5` |
| QEMU for `cp-run-072` | `2c7d3dba1a285f395ea04df5e96e844f4c18145680554133f9b68a7b501f7031` |

Tools: capstone 5.0.7 (`~/qemu-a6700-build/venv`) for the disassembly, the
repository machine source, and the observer-free runner
`python3 -m tools.research.a6700_cp_run` (HMP `pmemsave`/`info registers` only; no
gdbstub, no stepping).

## 2. Machine and runner change

`cp-loader-exec` no longer refuses `cp-cores > 1`. The refusal for `cp-cores != 1`
is removed; the `cp-loader=on` requirement stays. Every core resets at
`0xFE049000` in EL3 with EL2, and the loader itself decides each core's role from
MPIDR (`x19 = core id`) [O instructions]:

1. Core 0 runs the EL3 prologue, builds the identity tables, enables its MMU and
   reaches `0xFE049470`. There it marks byte `0xFE005000 + 0x1c + 0` and writes
   the first release: byte `+0x1c+cpu = 0` and word `+0xc+4*cpu = 0xFE049000` for
   cores 1..3 (`0xFE049498..0xFE0494AC`), `dsb sy`, `sev`.
2. Cores 1..3 run the same prologue (skipping the table build via
   `cbnz x19, 0xFE049470`), mark their own byte `0xFF` (`0xFE04947C`) and wait in
   the poll stub `0xFE0494C0` for that byte to read 0. The first release sends
   them back to `0xFE049000` (`br` to the word at `0xFE049518` = `0xFE049000`),
   where they park again.
3. At the cpapp hand-off `FUN_005A28` writes `0xFE0494F8` to `0xFE005010/+4/+8`
   and clears bytes `+0xd..+0xf` (`0xFE00501D..01F`), `dsb sy`, `sev`. The parked
   cores see 0, branch to `0xFE0494F8`, mark their byte `0xFF` again and take the
   eret helper to `0x00108000`.

No new device was added: the release is the loader's own mailbox and stub. The
runner's `--loader-exec` now passes the `--cores` value (default 4) instead of
forcing 1; `summary.json` records the effective `cores`.

## 3. The `0x607978` stop is a four-slot boot-step barrier [O]

The function at `0x607930(step)` (`cpapp-b.bin`, ARM):

```
0x607934  mov  ip, r0                     ; step
0x607938  mrc  p15,0,r0,c0,c0,5           ; MPIDR
0x607944  and  r0, r0, #0xf               ; cpu
0x60794c  add  r1, r0, r0, lsl #1         ; 3*cpu
0x607950  str  ip, [r6, r1, lsl #2]       ; steps[12*cpu] = step, r6 = 0x019E9614
0x60795c  add  lr, r1, r0, lsl #4         ; mutex block 0x019E9584 + 16*cpu
...
0x6079c0  ldrex/strex on [lr] (0xFF = free), wfe on contention
0x6079f4  ldr steps[0]; cmp ip; ldrge steps[1]; cmpge; ldrge steps[2]; cmpge
0x607a0c  bge 0x607a64
0x607a10  ... release the mutex before each wfe (0x607a48: str 0xff,[lr])
0x607a64  ldr steps[3]; cmp ip; blt back to the wait
```

The exit test is therefore "slots 0,1,2,3 >= step", and the mutex is released
before each `wfe` (`0x607974`). The park at `0x607978` seen in E9222 is this wait,
not a lock or IRQ deadlock.

Direct `bl 0x607930` sites in the image: `0x601068` (step 5, primary path) and
`0x60844C` / `0x608454` / `0x608474` (steps 1, 2, 5) in the secondary routine
`0x60843C`, which `0x60DB80` enters and `0x60DAD4`'s per-CPU stack stub precedes.
The observed one-core slot value is 1, so the primary path also publishes step 1
before the stage-3 publish; that call is indirect (none of the four direct sites
matches) and the pointer is [U].

## 4. Receipts

### 4.1 One core: the barrier cannot complete (`cp-run-072`, `cp-run-079`)

`cp-run-072` (QEMU `2c7d3dba…`) and `cp-run-079` (`153f6f04…`, after the lift) are
the same 1-core run with the E9222 handshake. Both end with the HMP `pmemsave`
(exit 0, harness end) and no `UNMAPPED`:

| window | value |
| --- | --- |
| `0x019E9614` (`steps`) | `steps[0] = 1`, `steps[1..3] = 0` |
| `0x019E9584` (`mutex0`) | `{0xFF, 0, 0x200000DF, 0}` — free, saved APSR |
| `0x011C7314` (`stage`) | `0` |
| `0x011DA014` (`handoff`) | `0x00108D94` (pointer to the release flag) |
| `0x00108D94` (`relflag`) | `1` |
| `0xFE005010..` (`mailbox`) | `0xFE0494F8` ×3, `+0x1C = 0xFF` |

So core 0 starts cpapp, releases the absent secondaries, publishes step 1 and
waits forever. The one-core mode still reaches the loader eret; it cannot finish
cpapp's boot.

### 4.2 Four cores: the loader release and the barrier (`cp-run-073`, `074`)

`cp-run-073` (`--cores 4`, no cpapp config):

| window | value | reading |
| --- | --- | --- |
| `0x019E9614` | `5, 5, 5, 5` | all four cores reached step 5 |
| `0x019E9584..0x019E95C4` | `0xFF` owner ×4 | all per-CPU mutexes free |
| `0x011C7314` | `0x0D` | core 0 advanced the boot stage to 13 |
| `0x011DA014` / `0x00108D94` | `0x00108D94` / `1` | secondaries released |
| `0xFE005000` | `0xFE0494F8` ×3; `+0x1C..+0x1F = 0xFF` ×4 | hand-off; every core marked |

No `UNMAPPED`. `cp-run-074` (HMP samples, no config) shows core 0 executing
`0x128268`, `0x5E94FC`, `0x602424`, `0x5F7CE0` and then all four cores in the idle
loop `0x005E94F8`/LR `0x005E94F4` (verdict `stalled`): without `tomco`/`Backup`
there is no further work.

### 4.3 Four cores with the constructed cpapp config (`cp-run-075`..`078`)

`cp-run-075` adds `tomco.txt`, `Backup-mapB.bin` and `DmmCfg.bin` at
`0x09A08E00`:

| window | value |
| --- | --- |
| `0x019D8070` (registry) | `0x025B6A68` |
| `0x019D8074/78` (cfg) | `0x09A08E00` / `0x0000ABC4` |
| `0x019E9614` / `0x011C7314` | `5,5,5,5` / `0x0D` |

The boottime log (`0xC0000`) completes every `UIN B`/`UIN E` init section
(`TOPPERS_KERNEL`, `USER_TSK_INIT1`, `PCIDMA_INIT`, …, `USER_TSK_DRV_INIT`), then
`USER_TSK_INIT2`, `tsk_init begin`, `upm_cp:Task Initialize` and `tsk_init call
0x0010..0x0094`; the klog (`0xE0000`) shows `Initialize kprint log @ 0x000E0000`,
`FirmVer: 32001_06.2025052401`, four `start_task>` lines, `2: pcieif_blog_ready`
and the known `[UART_DEBUG]: boot_init_dsp_drv_uart : BACKUP READ ERROR` (BK4
group `0x76`, E9219 §4). No `UNMAPPED`.

`cp-run-076` is the control: same four cores and `tomco.txt`, but the stock
`Backup.bin` and no `DmmCfg.bin` preload. Registry and cfg stay 0, so the
unit-config success is still driven by the constructed input, not by the loader
path (same control as `cp-run-046`).

`cp-run-077` (HMP samples, config) leaves cores 1..3 idle at `0x005E94F8` while
core 0 keeps executing (`0x1281F0`, `0x602388`, `0x6251F4`, `0x5F8214`,
`0x6252D8`) for the full 30 s; no `UNMAPPED`, no stall. `cp-run-078` dumps the ADC
state: `0x019CC650 = 0x00BD8ED9`, `+4 = 0`, `0x019CC658/65C = 1/1`,
`0x01A68C20 = 1`, and no `0xF1041xxx` access — identical to `cp-run-065` on the
AArch32 machine.

### 4.4 The AP handshake is still required with four cores (`cp-run-080`)

Four cores without `cp-pcie-ep=respond`: the loader plateaus at `CM:wait com fin`
(`LDR:PCIe unmatched` → `LD3:CM:wait com fin cont`), the mailbox keeps
`0xFE049000` at `+0x10/+0x14/+0x18` with `+0x1C..+0x1F = 0xFF`, and
`0x019E9614` stays all zero (cpapp never ran).

## 5. Controls and non-claims

* The multi-core result is not produced by a new device: the only machine change
  is the removed core-count refusal (plus the runner passing `--cores` through).
  The mailbox, the poll stub and both release values are the loader's own code and
  data.
* `cp-run-076` (stock Backup) and `cp-run-080` (no handshake) separate the causes:
  the registry needs the constructed input; the eret needs the declared handshake.
* No run in this record reports `UNMAPPED` or a `Taking exception` line for the
  loader stage; cpapp's own logs are the evidence that it executes.
* The `0x019E9614` values are guest writes, not preloads: cpapp memsets the area
  itself, so a reset-time preload could not seed it.

## 6. Limits

* **Two and three cores are untested.** The barrier has four slots; only 1 and 4
  cores were run. Whether cpapp tolerates missing slots is [U].
* **The handshake cell is [A]** (E9222): with it off the loader still plateaus,
  with four cores as well (`cp-run-080`).
* **The barrier site names are [I].** `0x607930` is a step/barrier routine by its
  instructions; the boot-step vocabulary (step 5, stage 13) follows the published
  `LD3:`/`tsk_init` logs, not a symbol table.
* **cpapp's next frontier is unchanged:** `tsk_init call 0x0094` is the `pbl_adc`
  init (E9219 §2, A6700_CP_STREAM_LINK §4), and the ADC completion path is as
  unmodelled as before. The loader stage no longer sits in front of it.
* **The loader release race is unproven.** Core 0's first release writes the ready
  byte before the release word (`0xFE04949C` before `0xFE0494A4`); a secondary
  woken by a spurious `wfe` return in that window could branch to a stale word.
  No run showed it, and `sev` is issued only after the loop, but the race is not
  excluded [I].
* **The eret runs secure** (`scr_el3 = 0x30`, `spsr_el3 = 0x13`), with a GIC that
  has no security extensions; any secure/non-secure distinction is unmodelled.

## 7. Next boundary

1. The `tsk_init call 0x0094` (`pbl_adc`) handler and its channel-0 completion
   wait — the same frontier as the AArch32 machine, now reached through the loader
   on four cores.
2. The real `"JUMP"` producer (AP or companion core), so `cp-pcie-ep=respond` can
   be retired.
3. 2- and 3-core variants to learn whether cpapp tolerates missing barrier slots.
4. A measured contract for the two plain PCIe pages (`0xF6400000`/`0xF6500000`) if
   a later path depends on a status bit they now answer 0 to.

## 8. Receipts and tests

Run directories (git-ignored, preserved): `cp-run-072-loader-barrier-1core`
(`2c7d3dba…`), `cp-run-073-loader-4core`, `cp-run-074-loader-4core-pcs`,
`cp-run-075-loader-4core-config`, `cp-run-076-loader-4core-stock`,
`cp-run-077-loader-4core-config-pcs`, `cp-run-078-loader-4core-adc`,
`cp-run-079-loader-1core-control`, `cp-run-080-loader-4core-noep` (all
`153f6f04…`). Each `summary.json` holds the exact command, input SHA-256 list and
QEMU SHA.

`tests/test_a6700_cp_run.py`: 42 tests OK
(`~/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_run`), with
`test_loader_exec_option_keeps_cores_and_adds_loader` replacing the former
"forces one core" test, the `cp-cores` refusal removed from
`test_loader_exec_mode_is_opt_in_and_a53` and from the real-QEMU refusal test, and
the default AArch32 runs still passing.
