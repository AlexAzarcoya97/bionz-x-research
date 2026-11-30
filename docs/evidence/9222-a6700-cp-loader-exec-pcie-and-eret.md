# E9222 - ILCE-6700 CP loader-exec: PCIe controller pages, the declared STBY/JUMP handshake and the observer-free `eret` into cpapp

Date: 2026-11-30. Offline QEMU 10.0.0 (`sony-a6700-cp`) only: no camera, USB, SD
or host `/dev/mem` access. Follows
[E9218](9218-a6700-cp-unit-config-stream-and-init1-progress.md),
[E9219](9219-a6700-cp-device-decode-and-backup-placement.md) and
[../A6700_CP_LOADER_EXEC.md](../a6700-cp/A6700_CP_LOADER_EXEC.md) §4-§6. Labels: **[O]**
observed in bytes, disassembly, machine source or a recorded guest measurement;
**[I]** inference; **[A]** assumption (a chosen value, not derived); **[U]**
unknown.

## 1. Inputs

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/loader_spi.bin` | 39,184 B, SHA-256 `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` |
| `artifacts/a6700-boot/cp-fw/MIS.bin` | 119,296 B, SHA-256 `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` (eret target, `--image`) | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin` | 384 B, SHA-256 `752c323149fa7259a9a00c2251f68d313164c645000108f72d78e9ca89d857c8` [A] |
| `artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin` | 8 B, SHA-256 `933093817ce63fc153225392cd4945cf5abf60be955e612b2bfb22eecae0a534` [A] |
| QEMU after this change | 33,896,400 B, SHA-256 `2c7d3dba1a285f395ea04df5e96e844f4c18145680554133f9b68a7b501f7031` |
| QEMU for the prior receipts (`cp-run-064`..`067`) | `0adfaeeb8921ff67b09ee8fe14f52657da1656a40de4b299379532cbc48886df` |

Tools: capstone 5.0.7 from `~/qemu-a6700-build/venv` for the disassembly and
constant checks, the repository machine source, and the observer-free runner
`python3 -m tools.research.a6700_cp_run` (no gdbstub, no stepping; HMP
`pmemsave`/`info registers` only).

## 2. Machine changes in this record

`emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`, loader-exec mode only (the default
Cortex-A15/AArch32 map and reset path are untouched [O tests]):

1. **Two plain PCIe controller pages**, `0xF6400000` and `0xF6500000`, 4 KiB each
   (`cp-loader-pcie0`/`cp-loader-pcie1`, `cp_create_regs`, stored values only).
   They cover every PCIe controller access of the previous diagnostic
   (`cp-run-067`): `0xF6400000/08/0C/18/1C/2C/34/3C/710/80C/890` and
   `0xF6500010..24`. No PCIe core, link, timer or interrupt behaviour [A].
2. **`cp-pcie-ep` (string property, default off)**: only `respond` enables it
   (`on`/`true` accepted; empty/`off`/`none`/`false` disable; anything else is
   refused). It requires `cp-loader-exec=on`, because the handshake belongs to
   the loader stage and its aliased view exists only there.
3. **The handshake cell**: four bytes at PA `0x00107F00`, the same IO region
   mapped twice (PA and `0x8_00107F00` alias of the IO region) so the loader's
   64-bit view and the 32-bit view share one word. Semantics: store the last
   written word; a read returns `0x504D554A` while the word is `0x59425453`
   (STBY); a write of 0 clears it. Nothing else is modelled [A].
4. **Runner flag `--pcie-ep-respond`** adds `cp-pcie-ep=respond`; it refuses to
   run without `--loader-exec`, and `summary.json` records `pcie_ep_respond`.

The `pbl_adc` channel-1 window stays at `0xF1041000` (the
[../A6700_CP_STREAM_LINK.md](../a6700-cp/A6700_CP_STREAM_LINK.md) §1/§4.1 correction,
recorded in [../A6700_CP_LOADER_EXEC.md](../a6700-cp/A6700_CP_LOADER_EXEC.md) §7 and still
pinned by `test_post_unit_config_device_windows`); no other window moved.

## 3. The handshake constants [O]

Both values are built with `mov`/`movk`, so neither exists as a 32-bit literal
(a raw scan finds neither). Instruction bytes:

| Value | Instructions (loader file offset) | Use |
| --- | --- | --- |
| `0x59425453` ("STBY") | `0x3FF8 mov w9,#0x5453`; `0x4000 movk w9,#0x5942,lsl16`; `0x4008 str w9,[x8]` with `x8 = 0x8_00107F00` | written by `CM:EP Set STBY` |
| `0x504D554A` ("JUMP") | `0x4048 mov w9,#0x554a`; `0x404c movk w9,#0x504d,lsl16`; `0x4054 cmp w8,w9` on `ldr w8,[0x8_00107F00]` | success test of `CM:wait com fin` |

The change request quoted the expected read as `0x554A504D` ("MPJU" in the same
little-endian convention). That is the byte-swapped word; the loader compares
against `0x504D554A`, and a cell answering `0x554A504D` would leave the
`b.ne 0xFE04D078` retry path. The cell implements the observed `0x504D554A`, and
`cp-run-069` confirms it: the loader logs `LDR:PCIe matched` and erets, which the
byte-swapped value would not produce. This difference is recorded rather than
silently following the request.

## 4. Receipts

All four runs use the §1 preload set and the same machine string except the two
new options; `summary.json` in each directory holds the full command, the input
SHA-256 list and the QEMU SHA.

### 4.1 `cp-run-068-loader-exec-pcie` - the windows remove the stop, the handshake remains

`-M sony-a6700-cp,cp-image=…/cpapp-b.bin,mmio-stop=on,cp-cores=1,cp-loader=on,
cp-loader-exec=on,cp-preload=0xfe040050=…;0xfe048800=…;0xfe049000=…;0xfe080000=…`,
`-smp 1`. No `UNMAPPED` line; verdict `exited` because the `--dump-after 12` HMP
`pmemsave` ended the run (harness end, not guest success). Log ring tail
(`0xFE20C028`):

```
LDR:PCIe send stand-by. time = 24260[us]
LD3:CM:EP Set STBY  done:24274 us
LDR:COPY MIS TRNG DATA @0x00000000fe080200 -> @0x0000000803e210fc
LD3:Cpy TRNG data   done:24345 us
LDR:PCIe unmatched. time = 24363[us]
LD3:CM:wait com fin cont:24374 us
```

Mailbox `0xFE005000..0xFE00501F` unchanged from the core-release values
(`0xFE005010/+0x14/+0x18 = 0xFE049000`, `+0x1C = 0xFF`); the hand-off
`0xFE0494F8` is absent. So the two pages are sufficient for the controller
traffic and the only blocker is the `"JUMP"` producer.

### 4.2 `cp-run-069-loader-exec-eret` - the declared handshake unblocks the sequence

Same as 4.1 plus `cp-pcie-ep=respond` (`--pcie-ep-respond`). Log ring tail:

```
LDR:PCIe send stand-by. time = 23833[us]
LD3:CM:EP Set STBY  done:23845 us
LDR:COPY MIS TRNG DATA @0x00000000fe080200 -> @0x0000000803e210fc
LD3:Cpy TRNG data   done:23914 us
LDR:PCIe matched. time = 24252[us]
LD3:CM:wait com fin done:24266 us
LDR:ldr_jump_to_kernel addr=0x108000
```

Mailbox dump (`0x20` bytes, xxd):

```
00000000: 0000 0000 0000 0000 0000 0000 0000 0000
00000010: f894 04fe f894 04fe f894 04fe ff00 0000
```

`0xFE005010/+0x14/+0x18 = 0xFE0494F8` is the value `FUN_005A28` writes at
`0xFE04EA7C..0xFE04EA94` before the eret helper; bytes `+0xd..+0xf` are cleared.
The cell dump at PA `0x00107F00` reads `4a 55 4d 50` ("JUMP"), the read-side
answer. Because this run also ended with the HMP quit, 4.2 alone is a
"loader decided to eret" receipt.

### 4.3 `cp-run-070-loader-exec-pcs` - the CPU is inside cpapp

`--timeout 20`, HMP `info registers -a` every 3 s, no gdbstub. Three identical
samples, verdict `stalled` (killed by the runner):

```
pc {'0': '00607978'}  lr {'0': '019e9584'}   (x3)
```

* `0x00607978` lies in `cpapp-b.bin` (base `0x00108000`, size `0x11102B8`), not in
  the loader (`0xFE049000..0xFE052910`); the loader cannot be running there.
* The dump is the AArch32 view (`R14`/`R15`); QEMU prints `X0..X30`/`PC` in
  AArch64 state. The CPU is in AArch32, as the eret helper sets
  (`spsr_el3 = 0x13`, `scr_el3 = 0x30`).

### 4.4 `cp-run-071-loader-exec-exc` - QEMU's own eret record

`--timeout 6 --trace-int` (`-d int,guest_errors,cpu_reset`), same inputs. The
555-byte `qemu.log` contains **no** `Taking exception` line and starts:

```
CPU Reset (CPU 0)
...
Exception return from AArch64 EL3 to AArch32 EL1 PC 0x108000
AArch32 mode switch from svc to irq PC 0x60dafc
AArch32 mode switch from fiq to und PC 0x60db1c
AArch32 mode switch from und to abt PC 0x60db2c
AArch32 mode switch from abt to sys PC 0x60db3c
```

`Exception return from AArch64 EL3 to AArch32 EL1 PC 0x108000` is QEMU's record
of the `eret` at loader file `0x4CD8` with `elr_el3 = 0x00108000`; the
`AArch32 mode switch` lines are cpapp's per-mode stack setup at
`0x60DAFC..0x60DB3C`. This is the ELR/PC confirmation for the hand-off.

The parked PC is the instruction after a `wfe` (`0x607974`): `0x6079C0..0x6079D4`
is an `ldrex`/`strex` lock with `0xFF` as the unlocked sentinel,
`0x6079DC..0x6079E4` is `clrex; wfe; b 0x6079C0`, and five ARM branches target
`0x607974` [O instructions; calling it a spinlock/critical section is I].

## 5. Controls and non-claims

* **Control for the handshake:** `cp-run-068` is identical except
  `cp-pcie-ep=respond` is absent, and it does not reach
  `LDR:ldr_jump_to_kernel`. The property is off by default and the default
  AArch32 command never carries it (runner test).
* **No new failure:** neither run prints `UNMAPPED`, and the 6 s `-d int` trace
  has no exception. The machine still answers the PCIe pages with stored values.
* **Not a link, not a boot:** the `PCIe Post-Init`, `LinkUp` and `Init-Dev` lines
  complete on stored values and time, and cpapp's own log windows (`0xC0000`,
  `0xE0000`) stay zero, so no cpapp subsystem is shown working.

## 6. Limits

* The handshake cell is [A]: a chosen answer to a producer that has not been
  found. It is not guest code and not a NOP; with it off the stock plateau
  returns.
* cpapp is **entered, not progressed** in these receipts: the only cpapp-side
  measurement is the CPU sitting in the `wfe` wait at `0x607978`.
* The `0xF6400000`/`0xF6500000` pages are plain storage [A]; no status bit, DMA or
  interrupt exists there.
* One core only; the loader's released cores 1..3 are written but absent.
* The eret enters **secure** AArch32 EL1 (`scr_el3.NS = 0`); QEMU's GIC has no
  security extensions, so any later secure/non-secure distinction is unmodelled
  [O for the values, U for the consequences].
* Timer/PLL behaviour under EL3 is unmeasured (`CNTFRQ_EL0 = 0x1E8480`; a
  read-or-write of `L2CTLR_EL1` whose write the a53 model ignores).

## 7. Next boundary

1. Identify the lock/owner at `0x00607978` and decide whether cpapp's first wait
   is a multi-core or an interrupt/event dependency. That is the next stop, now
   inside cpapp rather than in the loader.
2. Find the real `"JUMP"` producer (AP or a companion core) so `cp-pcie-ep=respond`
   can be retired; a two-core experiment needs its own documented mailbox
   contract.
3. Replace the two plain PCIe pages with a measured register contract if a later
   run depends on a status bit they now answer 0 to.

## 8. Receipts and tests

Run directories (git-ignored, preserved, QEMU `2c7d3dba…`):
`cp-run-068-loader-exec-pcie`, `cp-run-069-loader-exec-eret`,
`cp-run-070-loader-exec-pcs`, `cp-run-071-loader-exec-exc`. Earlier receipts
(`cp-run-064`..`067`, QEMU `0adfaeeb…`) remain valid for the stop, the alias and
the constructed-input run.

`tests/test_a6700_cp_run.py`: 42 tests OK with
`~/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_run`,
including the new `test_loader_exec_pcie_windows_and_ep_cell`,
`test_pcie_ep_respond_option`, `test_pcie_ep_respond_requires_loader_exec` and the
extended real-QEMU refusal test (three contract violations), with the three
pre-existing default-path runs still passing.
