# E9245 - ILCE-6700 CP: the second opt-in AIF/AIC page `0xF3511000` (port 17, CAM1) moves the stop to `0xF3C11008`

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or host
`/dev/mem` access. Follows [E9228](9228-a6700-cp-f3411008-family.md), whose fail-closed
stop with `cp-aif-window=on` was the read of `0xF3511008` (port 17), and the block
contract of [9237-a6700-cp-display-audio.md](9237-a6700-cp-display-audio.md) §8.1-§8.3.
Labels: **[O]** observed in bytes, disassembly, machine source or a recorded guest
measurement; **[I]** inference; **[A]** assumption (a chosen value, not derived);
**[U]** unknown.

**Result.** The new opt-in boolean machine property `cp-aif-window2` (default off) maps
exactly `0xF3511000` (4 KiB) — the CAM1 copy of the port-16 page, port rows
7/17/31/33 of the image's own table — as plain storage: word-addressable, reset 0,
writes read back, no side effects, no status/run bit, no clock, no interrupt, and
independent from `cp-aif-window` (unchanged, still `0xF3411000` only). Under the exact
E9228 flag set the fail-closed stop moves by exactly one page: baseline
`0xF3511008` → with `cp-aif-window2=on` **`0xF3C11008`** (port 40, `G2_CLV_L0_R2`)
at the same PC `0x00B44894`, the same `+0x8` field setter of E9228 §2.1; the window2-off
control stays at `0xF3511008`. The 20 s diagnostic shows the port-17 page holding
exactly one non-zero word, `0xF3511008 = 0x00111100` (the CAM1 mirror of the CAM0 end
state), every other word zero, and the boottime window through `tsk_init end`
byte-identical to E9228's receipts.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/tomco.txt` (default) | SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `cp-fw/loader_spi.bin` / `MIS.bin` | `314d372d…` / `4cd3e9bc…` (E9223 §1) |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c3231…` / `93309381…` (E9223 §1) |
| QEMU (this change) | `d5888269a849f78c8b3eb2ddf8cd72dc307ab7becb4edaf2b30a71c0b625d63e` |
| QEMU (E9228 final, without this change) | `6193ca7306221ef1e6f75ffdf7a31f0d996ecb7dd3806ce03591c44e988f7db5` |
| `hw/arm/sony-a6700-cp.c` after this change | SHA-256 `ff6fdcfd075396b1aed44c4e6aff5e82dba53ca47260a98d3dcf34d2137ad944` |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `91fc1312fcc69ef55dc9a4ca1c92007fe064b1c46a97c6168efba70467023e6b` |
| `tests/test_a6700_cp_run.py` after this change | SHA-256 `f30d747e90efee6f802d0ecdd2a8b80595ccf4c95885a98c186b37fca81bac01` |

The binary of this change is snapshotted at
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-d5888269` and every receipt
below names that snapshot. The build used the serialized
`install_machine.sh` + `ninja` workflow over the shared tree; the AP machine
`sony-a6700.c` was not modified here. Tools: the observer-free runner
`$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run` (no gdbstub, no
stepping; the only probes are the fail-closed stderr line and the final HMP
`pmemsave`), and the static receipts of E9228 §2 (setter `0x00B4486E`, port table
`0x010E391C`, group table `0x00D345D8`) reused as-is; no new decompile was needed for
this page because the CAM1 rows are the same measured table
(`artifacts/a6700-boot/analysis/cp-aif-port/port-table.txt`).

| Run | Options | Verdict |
| --- | --- | --- |
| `cp-run-130-aif-port17-baseline` | `d5888269`, E9228 flags, `--cp-aif-window`, fail-closed, timeout 40, `--no-hmp-sample` | exit 2, stop `0xf3511008` pc `0x00b44894` (E9228 reproduced) |
| `cp-run-131-aif-port17` | same + `--cp-aif-window2` | exit 2, stop **`0xf3c11008`** pc `0x00b44894` |
| `cp-run-132-aif-port17-off` | same as 131 but `--cp-aif-window2` off | exit 2, stop `0xf3511008` pc `0x00b44894` (control) |
| `cp-run-133-aif-port17-diag` | both windows, `--mmio-stop off`, `--dump-klog --dump-after 20`, `--dump-mem 0xF3511000:0x1000:cp-aif-port17`, timeout 45 | exit 0 at the 20 s HMP dump (harness end); first unmapped `0xf3c11008` pc `0x00b44894`; page end state §4 |

Exact command of the model run (`cp-run-131`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-d5888269 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-131-aif-port17 \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2 \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20
```

Fail-closed receipt lines (`stderr.log`, after the usual `A6700GICDBG` GIC-debug
lines) [O]:

```
cp-run-130  a6700-cp: UNMAPPED read addr=0xf3511008 size=4 val=0x0 pc=0x00b44894
cp-run-131  a6700-cp: UNMAPPED read addr=0xf3c11008 size=4 val=0x0 pc=0x00b44894
cp-run-132  a6700-cp: UNMAPPED read addr=0xf3511008 size=4 val=0x0 pc=0x00b44894
```

## 2. The contract

`hw/arm/sony-a6700-cp.c` gains one boolean property `cp-aif-window2`, default `false`
in `instance_init`, mapped only under its own guard `if (s->aif_window2)`:

* region `cp-aif-port17` at `CP_AIF_PORT17_BASE = 0xF3511000`, `CP_AIF_PAGE = 0x1000`,
  created by the same `cp_create_regs(..., false)` primitive as every other scaffold
  window: stored words, reset 0, whole-word writes, reads return the last written word
  [A];
* **nothing else**: no port status/run bit, no clock gate, no transfer, no descriptor
  walk, no interrupt [A]. The E9237 §8.1 acceptance style is kept, and the machine
  comment names the measured evidence: the walk `FUN_0076F654` issues port 17 right
  after port 16 (group table `{16,17,40,…}` at `0x00D345D8`), the access is the read
  half of the `+0x8` field setter at PC `0x00B44894`, and `+0x8` has no reader in the
  image other than that RMW (E9228 §2.1, §2.3, §2.5) [O for those receipts];
* `cp-aif-window` is untouched: same property, same single `0xF3411000` page, appended
  order in the machine options unchanged [O source];
* no other AIF page is mapped and no wide window is created: exactly two
  `cp_create_regs(sysmem, "cp-aif-…")` calls exist in the source (pinned by test), so
  `0xF3822000`, `0xF3922000`, `0xF3832000`, `0xF3932000`, `0xF3C11000`, `0xF3C22000`,
  `0xF3C32000`, `0xF3580000`, `0xF3582000` and the rest of E9237 §2 stay fail-closed
  [O source + control run].

The runner `tools/research/a6700_cp_run.py` gains the flag `--cp-aif-window2`
(appends `,cp-aif-window2=on` after `cp-aif-window=on`) and the `summary.json` field
`cp_aif_window2`, mirroring `cp_aif_window` [O source]. The runner docstring documents
both pages separately.

The port-17 page is the right next page because the image's own table puts the CAM1
copies there [O, `port-table.txt` receipt]:

| port | base | secondary | field | name |
| ---: | --- | --- | ---: | --- |
| 7 | `0xF3511000` | `0xF3511480` | 5 | `PBL_AIC_PORT_G0_CAM1_L0_W2` |
| **17** | **`0xF3511000`** | **`0xF3511300`** | **2** | **`PBL_AIC_PORT_G1_CAM1_L0_R2`** |
| 31 | `0xF3511000` | `0xF3511380` | 3 | `PBL_AIC_PORT_G1_CAM1_L0_W0` |
| 33 | `0xF3511000` | `0xF3511400` | 4 | `PBL_AIC_PORT_G1_CAM1_L0_W1` |

## 3. The stop move, run by run

* **Baseline (`cp-run-130`).** The new binary with `cp-aif-window2` default off
  reproduces E9228 `cp-run-116` exactly: exit 2, read of `0xF3511008` at PC
  `0x00B44894`. The added property is inert when off [O].
* **Change (`cp-run-131`).** With both pages mapped the stop is the read of
  **`0xF3C11008`** at the same PC `0x00B44894` — port 40, `PBL_AIC_PORT_G2_CLV_L0_R2`,
  exactly the third address of E9228 §2.3's measured first-touch order [O]. Nothing
  else in the receipt changes: the `A6700GICDBG` stderr prefix is the same shape, and
  the boottime window of the diagnostic (§4) is byte-identical through `tsk_init end`.
* **Control (`cp-run-132`).** Same command without `--cp-aif-window2`: stop back at
  `0xF3511008`, PC `0x00B44894`. The property is the only difference between 131 and
  132 [O].

## 4. Diagnostic (`cp-run-133`): the page end state and the rest of the pass

`--mmio-stop off`, both windows on, 20 s dump window, one extra HMP `pmemsave` of the
mapped page (`--dump-mem 0xF3511000:0x1000:cp-aif-port17`; `pmemsave` reads through
the region's stored-word ops, so the dump is the page's own state). The run ends at the
20 s HMP quit (exit 0, harness end, not guest success); the first unmapped line is
byte-identical to `cp-run-131`'s stop [O].

**Page contents** (4 KiB, 1024 words) [O]:

```
0xF3511008 = 0x00111100   (the only non-zero word; all 1023 others read 0)
```

The composition is [I] from the same table and setter E9228 §4 proved for the CAM0
page, applied to the CAM1 rows above: field writes of value 1 at fields 2/3/4/5 of
ports 17/31/33/7 → `0x00000100 | 0x00001000 | 0x00010000 | 0x00100000 =
0x00111100`. The measured end state matches the CAM0 page's `0xF3411008 = 0x00111100`
(E9228 §4) word for word; the hardware meaning of the four fields remains **[U]** and
nothing more is claimed.

**First-unmapped list** (64 distinct addresses logged; first 14) [O]:

```
0xF3C11008  0xF3822008  0xF3922008  0xF3C22008  0xF3832008  0xF3932008
0xF3C32008  0xF3580008  0xF3582008                (the 9 remaining port pages)
0xF3480010 (pc 0x007744bc)  0xF3480000 (0x007744c6)  writes 0xF3480070/38/1004 …
```

i.e. E9228 §2.3's first-touch order with the first two pages now answered: the nine
remaining port pages, then the `0xF3480000` sub-block (E9237 §6). All port-page
accesses are at PC `0x00B44894` [O].

**Boottime/klog window.** The first 87 boottime strings are byte-identical to E9228's
`cp-run-119-aif-diag` and `cp-run-120-aif-window-polled` receipts (diff shows only the
continuation after line 87): `tsk_init end` at line 87, then `LIF Init`,
`CAIF Task Initialize`, `ADAM_BOOT`, `Snapshot Debug Image Saved` — the same diagnostic
continuation as E9228 §5.4 — and the klog ends in the known data abort of the
diagnostic policy (`DFSR 0x00000807`, `DFAR 0x00000000`, E9224 §4) [O]. So the second
page does not perturb the init window, exactly as the first page did not (E9228
§5.3).

## 5. Controls

| Run | `timer-irq` | `dma-window` | `aif-window` | `aif-window2` | Result |
| --- | --- | --- | --- | --- | --- |
| `cp-run-130` | on | on | on | **off** | exit 2 at `0xF3511008` |
| `cp-run-131` | on | on | on | **on** | exit 2 at **`0xF3C11008`** |
| `cp-run-132` | on | on | on | off | exit 2 at `0xF3511008` |
| `cp-run-133` | on | on | on | on | diagnostic, first unmapped `0xF3C11008` |

The opt-in is the only difference between 131 and 132; with it off the new binary
behaves exactly like E9228's (130 vs E9228 `cp-run-116`). Inertness where the guest
does not reach the page is inherited from E9228's control set (`cp-run-121`/`-118`
there); no separate window2-only default-configuration run was made here, so
"window2 alone is inert without the timer IRQ" is **[I]** from the guard being
source-identical to `cp-aif-window`'s, not a new measurement.

## 6. Limits

* The page is plain storage. The hardware meaning of the `+0x8` fields (2/3/4/5 per
  port row) and of every other word is **[U]**; only the guest's own writes are
  answered. Any hardware-set status/run bit, clock-ack or error flag a later path
  might poll at this page would read 0 and could spin; nothing in the recorded window
  polls it (E9228 §2.5 for the CAM0 page, same API here).
* The port field's *effect* is not modelled: no image data moves, no interrupt is
  raised, the clock ids of E9228 §2.4 remain OS-level requests with **[U]** GIC
  INTIDs.
* The diagnostic's continuation past `ADAM_BOOT` is the known data abort of the
  `--mmio-stop off` policy, not a boot success.
* The task name behind the AIF pass remains **[U]** (E9228 §2.4).
* The E9228 timing note about the default (no `cp-timer-irq`) configuration applies
  unchanged; every run here used the stable timer-IRQ configuration.

## 7. Files and tests

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (`cp-aif-window2`, the one page,
its labeled `[O]/[A]` contract comment, the updated port-0 comment that now excludes
`0xF3511000` from the fail-closed list), `tools/research/a6700_cp_run.py`
(`--cp-aif-window2`, `summary.json` field `cp_aif_window2`, docstring),
`tests/test_a6700_cp_run.py`.

`$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_run -q`:
**50 tests OK** (E9228's 47 plus three). New tests:

* `test_cp_aif_window2_option` — default and window-one commands carry no
  `cp-aif-window2`; with the flag the machine option ends
  `…,cp-aif-window=on,cp-aif-window2=on`;
* `test_cp_aif_window2_summary_field` (`SummaryFieldTests`) — runs the real `run()`
  against a stub QEMU binary and asserts `summary.json` records `cp_aif_window2`
  true, `cp_aif_window` false, and the machine option in the recorded command;
* `test_aif_window2_is_one_opt_in_plain_page` — machine-source pin:
  `#define CP_AIF_PORT17_BASE 0xF3511000ULL`, the default-off guard
  (`->aif_window2 = false;`, `if (s->aif_window2) {`), exactly two `cp-aif` regions
  (port0 + port17), the port-17 create outside the port-0 guard, and the property
  registration. The existing `test_aif_window_is_one_opt_in_plain_page` pin was updated
  from "exactly one AIF region" to two (port 17 under its own switch); its
  `cp-aif-window` assertions are unchanged.

Suite-wide knowledge-map/research-status registration failures caused by this new
evidence file are expected and are the owner-side registration job (add `"E9245"` to
`records` in `docs/map/sources/qemu-a6700.toml`, then `knowledge_map build` and
`render_research_status --write`); they are not fixed here because the shared map and
status documents are outside this change's file set.

## 8. Next boundary

1. `0xF3C11008` (port 40, `PBL_AIC_PORT_G2_CLV_L0_R2`, page `0xF3C11000`): the same
   `+0x8` setter at the same PC. A third opt-in page would move the stop to
   `0xF3822008` (port 0, `G0_CAM0_L1_R0`), per the measured order of §4.
2. After the nine remaining port pages: `0xF3480000` (E9237 §6/E9228 §3.1) needs a
   measured per-register contract over at least 64 KiB — per E9237 §8.3 it must not be
   a blanket 4 KiB window.
3. Then `0xF5800818` (VPH/SYSV family), `0xF34000A0/AC` (AIF control) and
   `0xF3A2E804` (the 65th first-touch), and finally the diagnostic policy's data abort
   with `DFAR 0` at `ADAM_BOOT`.
