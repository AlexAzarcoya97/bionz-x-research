# E9227 - ILCE-6700 CP: entry 0x0096 is the PL330/DMA330 initialiser; two plain controller pages let it return

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or host
`/dev/mem` access. Follows [E9224](9224-a6700-cp-adc-wait.md), whose fail-closed stop
was the PL330 read at `0xF1056000`. The register/INTID contract is written up in
[../A6700_CP_PL330.md](../a6700-cp/A6700_CP_PL330.md). Labels: **[O]** observed in bytes,
disassembly, machine source or a recorded guest measurement; **[I]** inference; **[A]**
assumption (a chosen value, not derived); **[U]** unknown.

**Result.** `tsk_init` entry `0x0096` is `0x00572E18(5)`, which only calls
`0x00BD9C38` — the initialiser of the **two PL330/DMA330 controllers** at `0xF1056000`
and `0xF1057000`. That function resets each controller through the SCU reset
registers, reads the controller word at `+0x0`, treats `(word & 0xF) == 0` as idle, and
enables eight channel INTIDs plus one manager INTID per controller from the image's
own static INTNO table. The only MMIO the reached path performs is that `+0x0` read.
The new opt-in `cp-dma-window=on` maps exactly those two 4 KiB pages as plain storage
(reset 0 = idle, read-back of writes, **no** command execution and **no** completion
interrupt), which is the measured minimum and is labelled [A] for everything it does
not answer. With it the fail-closed run's boottime ring records every entry from
`0x0095` to `0x00f0`, the sixteen `tsk_init act` records and `tsk_init end`; the first
unmapped access moves to `0xF3411008` (read at `0x00B44894` on cpu 2, a different task
or ISR, not the init thread). The per-channel config page `0xF1058000` is deliberately
left unmapped.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/loader_spi.bin` / `MIS.bin` | `314d372d…` / `4cd3e9bc…` (E9223 §1) |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c3231…` / `93309381…` (E9223 §1) |
| QEMU (this change) | `f435bee32159b3a2c484cbed91e1ef10a59a6822cfcb5140d1f939180efe273b` |
| QEMU (E9224 final, without this change) | `914b2cecfafd4aab1e9ebd9b689127aed6076f2791fbd5d661086de681f3ded6` |
| `hw/arm/sony-a6700-cp.c` after this change | SHA-256 `b366eaa745786d42c3929856b96466ac24301b73aca42a939fca648f02b763da` |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `1d0b74090129673d8405b1167ab4e61c1beb73c277eb5c6e266d44d604e05a8a` |

Tools: capstone 5.0.7, the shared Ghidra 12.1.4 CP program `/cp/cpapp-b.bin`
(read-only `force_decompile`), the observer-free runner
`python3 -m tools.research.a6700_cp_run`, and QEMU's `-d exec,nochain -dfilter` TB
trace (no gdbstub, no stepping). The QEMU binary is snapshotted at
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-f435bee3`.

**Build-tree note.** The shared build tree `~/qemu-a6700-build/qemu-10.0.0/build` is
rebuilt by other sessions: at the end of this session its binary was
`b0acf69a0567743152d30bc840e5201f09c2f0b84bc369b58d533c0b8a0cca12` (same CP source,
other agents' changes). Every receipt here therefore names the snapshot
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-f435bee3`.

| Run | Options | Verdict |
| --- | --- | --- |
| `cp-run-110-dma-failclosed` | `--cp-timer-irq --cp-dma-window`, fail-closed | exit 2, stop `0xf3411008` pc `0x00b44894` |
| `cp-run-112-dma-window` | same, ring polled with `analysis/cp-boot-win-probe.py` | exit 2, ring through `tsk_init end` |
| `cp-run-111-dma-diag` | `--cp-timer-irq --cp-dma-window --mmio-stop off`, dump 20 s | full `tsk_init` list, `LIF Init`, `ADAM_BOOT` |
| `cp-run-113-dma-only` | `--cp-dma-window` only (no timer IRQ), dump 20 s | plateau `0x0094`, 0 unmapped |
| `cp-run-114-default-on-f435` | no machine flag, dump 20 s | plateau `0x0094`, `0x01A68C20 = 1` |
| `cp-trace-010-dma-entry` | `-d exec,nochain -dfilter 0x153390+0x300,0xb44800+0x120`, fail-closed | cpu 2 at `0xb4486e→0xb44880→0xb44894`, cpu 0 in the logger |

Exact command of the fail-closed receipt (`cp-run-110`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-f435bee3 \
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-110-dma-failclosed \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cores 4 \
  --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20
```

## 2. Entry 0x0096 is a DMA initialiser, nothing else

The `tsk_init` loop (`0x00153354`) logs the id and calls the handler [O]:

```
0x15340c  movs r0,#0x96
0x15340e  bl   0x1535bc          ; log "tsk_init call 0x0096"
0x153412  movs r0,#5
0x153414  bl   0x572e18          ; handler, argument 5
```

`0x00572E18` is three instructions [O]:

```
0x572e18  push {r7,lr}
0x572e1c  bl   0xbd9c38          ; DMA init, r0 = 5
0x572e20  cbz  r0,0x572e2c       ; 0 = success -> return
0x572e22  adr  r0,#0xc ; pop {r7,lr} ; b.w 0x522304   ; error report
```

So `0x0096` expects nothing from the DMA except a zero return from `0xBD9C38`. The
only failure it can report is a failing `ena_int` (see §3), not a device status.

## 3. `0x00BD9C38(timeout_units)`: two PL330 controllers

Register/structural facts, all [O] from the instruction bytes:

| Item | Value |
| --- | --- |
| Controller 0 base | `0xF1056000` (`movw r3,#0x6000 ; movt r3,#0xf105`) |
| Controller 1 base | `0xF1057000` (`base + ctrl<<12`, loop `cmp r8,#1 ; ble`) |
| Per-controller state | `0x019CC66C + 0x8C*ctrl`: `+0x80` = controller base, `+0x84` = `0x3E8*arg` = 5000, `+0x88` = `0x02081004` |
| Reset | SCU module ids `8+ctrl` via `0xBD307E` (assert) / `0xBD30B6` (deassert), then `0x5E7D7C(1)` |
| Idle test | `ldr r0,[base+0] ; tst r0,#0xF ; beq` continue |
| Channel INTIDs, ctrl 0 | `0x138..0x13F` (312..319) |
| Manager INTID, ctrl 0 | `0x158` (344) |
| Channel INTIDs, ctrl 1 | `0x159..0x160` (345..352) |
| Manager INTID, ctrl 1 | `0x179` (377) |

The INTID bases are built as `r2 = 0x138` (`0xBD9C4E`) and `r5 += 0x21` per controller
(`0xBD9CEA`), and the manager as `0x158 + ctrl*0x21` (`0xBD9CDE`). All of them are
entries of the image's static INTNO table at `0x00E8C1F0` (§4), and all are below the
OS maximum INTNO `0x1D2` (`[0x019DBCE8+0x1210]`) that `0x602E84` checks before it
writes `GICD_ISENABLER` [O].

Logical channel mapping is the image's own table pair [O, `0x00CCE340` / `0x00CCE380`]:

```
channel 0..7  -> controller 0, local channel 0..7
channel 8..15 -> controller 1, local channel 0..7
```

The initialiser is therefore "reset both engines, check they report idle, enable the
16 channel interrupts and the 2 manager interrupts". It programs **no** transfer.

## 4. Interrupt handlers behind those INTIDs

From the static INTNO table (`0x00E8C1F0`, 0x1C-byte entries: `+0x0C` INTID, `+0x14`
Thumb handler) [O]:

| INTID | Handler | Role |
| --- | --- | --- |
| `0x138..0x13F` | `0xBD98F5`, `0xBD99A5`, `0xBD99AD`, `0xBD99B5`, `0xBD99BD`, `0xBD99C5`, `0xBD99CD`, `0xBD99D5` | controller 0 channels 0..7 |
| `0x158` | `0xBD99DD` | controller 0 manager |
| `0x159..0x160` | `0xBD99E5`, `0xBD99ED`, `0xBD99F5`, `0xBD99FD`, `0xBD9A05`, `0xBD9A0D`, `0xBD9A15`, `0xBD9A1D` | controller 1 channels 0..7 |
| `0x179` | `0xBD9A25` | controller 1 manager |

Those handlers are never entered in these runs: no transfer is started.

## 5. What the machine models, and what it does not

`cp-dma-window=on` creates two 4 KiB plain-storage regions
(`cp_create_regs(..., "cp-dma0", 0xF1056000, 0x1000, false)` and the same at
`0xF1057000`). The contract is exactly the set of observations above:

* **Measured and answered:** `+0x0` reads as 0 after reset, which the initialiser
  requires (`(word & 0xF) == 0`); writes are read back (`cp_regs` storage).
* **[A] invented:** nothing, because the reached path reads only `+0x0` and writes
  nothing. The reset value 0 is the device's reset state as the code expects it; it is
  not a measurement of silicon.
* **Not modelled:** command/descriptor execution, the command-queue registers, the
  per-channel config word at `0xF1058000 + ctrl*0x1000 + ch*0x20 + 0x110`
  (`0xBDA084`), transfer completion, error/fault status beyond `+0x0 & 0xF`, and the
  18 interrupt sources. A later path that polls any of them would spin or be stopped by
  the fail-closed map; the page `0xF1058000` is intentionally not mapped.

The command builder in the same module (`0xBD9D26` writes 6-byte records
`0xBC | index | u32`, `0xBD9D66`/`0xBD9DB2` write `0x20|len`, `0x29`, `0x30` forms) is
the PL330 command-queue encoding; it writes into RAM buffers only and is not reached
here [O for the bytes; I for the "PL330 command" reading].

## 6. Receipts

### 6.1 Fail-closed: the boundary moves to `0xF3411008`

`cp-run-110` (exit 2):

```
a6700-cp: UNMAPPED read addr=0xf3411008 size=4 val=0x0 pc=0x00b44894
```

`cp-run-112` (same options, ring polled with `analysis/cp-boot-win-probe.py`) keeps a
complete boottime window: 131,072 B, 87 records, cursor `0x1890`, and the extracted
strings include [O]:

```
0:  2AC M  tsk_init call 0x0096
0:  2AC M  tsk_init call 0x0097
...
0:  2AC M  tsk_init call 0x00f0
0:  2AC E  tsk_init end
```

So `0x0096` returned, and the entries after it ran, before the first unmapped access.

### 6.2 The new stop is not the init thread

`cp-trace-010` (fail-closed, `-d exec,nochain`) ends with [O]:

```
cpu0 0x00153634 0x0015363c 0x00153598     ; the tsk_init logger, still alive
cpu2 0x00b4486e 0x00b44880 0x00b44894     ; the field-set helper that reads 0xF3411008
```

`0xB44894` is `ldr r3,[r0,#8]` inside a generic "set a field of device instance r0"
helper that resolves the instance pointer from the table at `0x010E0000`. The
`0xF3411008`/`0xF3511008`/`0xF3C11008` family is therefore touched by another task or
ISR, not by `0x0096`.

### 6.3 Diagnostic: the whole init sequence completes

`cp-run-111` (`--mmio-stop off`) records [O]: the entries `0x0096` … `0x009e`, `0x0090`,
`0x00a0`, `0x00b0`, sixteen `tsk_init act 0x00d5..0x00e4 0x0000` records, `0x00c0`,
`0x00d0`, `0x00e0`, `0x00f0`, `tsk_init end`, then `LIF Init`, `CAIF Task Initialize`,
`ADAM_BOOT`, `Snapshot Debug Image Saved` and the exception monitor (the data abort
E9224 §4 already records for this diagnostic policy). Registry `0x019D8070 =
0x025B6A68`, cfg `0x09A08E00`/`0x0000ABC4`, stage `0x011C7314 = 0x0D` [O].

## 7. Controls

| Run | `cp-timer-irq` | `cp-dma-window` | Result |
| --- | --- | --- | --- |
| `cp-run-114-default-on-f435` | off | off | plateau `0x0094`, no unmapped (`0x01A68C20 = 1`) |
| `cp-run-104-default-final` (E9224) | off | off | plateau `0x0094`, no unmapped |
| `cp-run-103-timerirq-final` (E9224) | on | off | exit 2 at `0xF1056000` pc `0xBD9C8A` |
| `cp-run-113-dma-only` | off | on | plateau `0x0094`, **0** unmapped |
| `cp-run-110` | on | on | exit 2 at `0xF3411008` pc `0xB44894` |

`cp-run-113` shows the window is inert where it is not reached (the guest never enters
`0x0096` without the timer IRQ), and `cp-run-103` vs `cp-run-110` shows that the DMA
pages are what move the boundary from `0xF1056000` to `0xF3411008`.

## 8. Limits

* The DMA pages are plain storage. Nothing about a real PL330 — microcode, command
  queue, burst/transfer, peripheral request lines, abort/status bits — is modelled, and
  no completion interrupt can arrive. If a later path starts a transfer it will either
  read a zero status or be stopped by the unmapped `0xF1058000` config page.
* `0x02081004` stored at `struct+0x88` and the `5000` at `+0x84` are recorded as the
  image's own init values; their fields are not decoded [U].
* The `0xF3411008` family is not decoded here; the record only shows that the access
  comes from another context and that the init thread is alive.
* The 18 INTIDs are enabled but never raised; nothing in this record claims their GIC
  delivery works.
* The constructed E9218 input is unchanged: `cp-run-112` still uses `Backup-mapB.bin`
  and the `DmmCfg.bin` preload [A].

## 9. Files and tests

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (`cp-dma-window`, the two
regions, the `CP_DMA*` contract comment), `tools/research/a6700_cp_run.py`
(`--cp-dma-window`, `summary.json` field `cp_dma_window`),
`tests/test_a6700_cp_run.py` (a runner-option test and a machine-source test that pins
the opt-in block, the two pages and the deliberate absence of `0xF1058000`).
`tests.test_a6700_cp_run`: 45 tests OK; the whole suite
(`python -m unittest discover -s tests -q`): **3,521 tests OK, 411 skipped**
(`tests/test_a6700_cp_run.py` SHA-256
`86bd791d88e5d83cd038e8dbd017fcf979ccf2a6b913e4f83293778b9d931928`).

The map registration follows the same mechanical rule as E9224: `E9227` is added to
`records` (and the `deep_reviewed` span extended) in
`docs/map/sources/qemu-a6700.toml`, then `knowledge_map build` and
`render_research_status --write` regenerate the derived pages. No other document is
edited by hand.
