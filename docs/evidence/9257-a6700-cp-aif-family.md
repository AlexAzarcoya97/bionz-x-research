# E9257 - ILCE-6700 CP: the measured AIF/AIC port-family window (`cp-aif-family`), nine staged stop moves to `0xF3480010`

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or host
`/dev/mem` access. Follows [E9245](9245-a6700-cp-port17-window.md), whose fail-closed stop
with `cp-aif-window=on,cp-aif-window2=on` was the read of `0xF3C11008`, and the block
contract of [9237-a6700-cp-display-audio.md](9237-a6700-cp-display-audio.md) §2, §8.2 and
§8.3. The first page's receipts are [E9228](9228-a6700-cp-f3411008-family.md) §2/§5.
Labels: **[O]** observed in bytes, disassembly, machine source or a recorded guest
measurement; **[I]** inference; **[A]** assumption (a chosen value, not derived);
**[U]** unknown.

**Result.** An opt-in integer machine property `cp-aif-family` (default 0, range 0..9)
maps the first N pages of the measured remaining AIF/AIC port order as plain 4 KiB
storage: word-addressable, reset 0, writes read back, no side effects, no status/run
bit, no clock gate, no transfer, no interrupt. It is independent of the two booleans
`cp-aif-window` (`0xF3411000`) and `cp-aif-window2` (`0xF3511000`), and it creates only
the pages below the given count — no page outside the nine-address list and no wide AIF
window. With the E9228/E9245 flag set, every increment moves the fail-closed stop by
exactly one measured page at the same port-field PC `0x00B44894` (N = 1..8); at N = 9 the
stop leaves the port family and becomes the read of the next block,
**`0xF3480010`** at PC `0x007744BC` (the `0xF3480000` block of E9237 §6). The 20 s
diagnostic shows each of the nine pages holding exactly one non-zero word, `+0x8`, the
guest's own field write; the first 87 boottime strings through `tsk_init end` are
byte-identical to E9245's `cp-run-133` receipt.

## 1. Inputs and receipts

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/tomco.txt` (default) | SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `cp-fw/loader_spi.bin` / `MIS.bin` | `314d372d…` / `4cd3e9bc…` (E9223 §1) |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c3231…` / `93309381…` (E9223 §1) |
| QEMU (this change) | `5ae477f33170e3c079c9ba2fc023b0a21f33c9a6fb148f826347b9cf91dd327a` |
| QEMU (E9245 final, without this change) | `d5888269a849f78c8b3eb2ddf8cd72dc307ab7becb4edaf2b30a71c0b625d63e` |
| `hw/arm/sony-a6700-cp.c` after this change | SHA-256 `117dde88590f0aa986bc7025070ee51d8fcea55600c9a47b61bc4a088bca9a6c` |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `052563d1cf54ecdb1b8ccb22a8d785917fa6282486ae59fddc3b342a6e3d236c` |
| `tests/test_a6700_cp_aif_family.py` (new) | SHA-256 `705caad4244defdba621083eb36ad720320e99a38167c4ce02ad7da00b504210` |
| `tests/test_a6700_cp_run.py` (unchanged here) | SHA-256 `f30d747e90efee6f802d0ecdd2a8b80595ccf4c95885a98c186b37fca81bac01` |

The binary of this change is snapshotted at
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-5ae477f3` and every receipt
below names that snapshot. The build used the serialized `install_machine.sh` + `ninja`
workflow over the shared tree; the AP machine `sony-a6700.c` was not modified here. The
runner is the observer-free `$HOME/qemu-a6700-build/venv/bin/python -m
tools.research.a6700_cp_run` (no gdbstub, no stepping); the only probes are the
fail-closed stderr line and the final HMP `pmemsave`. The static receipts (setter
`0x00B4486E` read at `0x00B44894`, port table `0x010E391C`, group table `0x00D345D8`) are
E9228 §2's and are reused as-is; no new decompile was needed for the plain-storage
contract.

## 2. The contract

`hw/arm/sony-a6700-cp.c` gains one integer property `cp-aif-family`, default `0` in
`instance_init`, bounded to `0..CP_AIF_FAMILY_PAGES` (`CP_AIF_FAMILY_PAGES = 9`) in its
setter [O source]:

* the page list is the static `cp_aif_family_bases[9]` array — the measured remaining
  order of E9237 §2/§8.2 and E9245 §4 (table in §3) [O];
* the mapping loop `for (unsigned i = 0; i < s->aif_family; i++)` creates region
  `cp-aif-family<i>` at `cp_aif_family_bases[i]`, size `CP_AIF_PAGE` (`0x1000`), through
  the same `cp_create_regs(..., false)` primitive as every scaffold window: stored words,
  reset 0, whole-word writes, reads return the last written word [A];
* **nothing else**: no port status/run bit, no clock gate, no transfer, no descriptor
  walk, no interrupt [A]. E9237 §8.2's rule is kept literally: each page exists only up
  to the measured count, so page N+1 stays unmapped and fail-closed, and no wide window
  is created;
* `cp-aif-window` and `cp-aif-window2` are untouched: same properties, same single
  pages, same append order in the machine options [O source]. The family count does not
  include either page and neither page is implied by it;
* the source comment cites E9237 §8.2 and E9245 and states the no-wide-window rule; the
  property description repeats the nine addresses and "only the pages up to N exist"
  [O source].

The runner `tools/research/a6700_cp_run.py` gains `--cp-aif-family N` (integer choices
0..9) and appends `,cp-aif-family=N` after `cp-aif-window2=on` only when `N > 0`, so the
default command and every earlier receipt's command stay byte-identical; the flag is
validated again in `build_cmd` and `summary.json` records `cp_aif_family` [O source +
tests]. The default-off path is the control run `cp-run-169`, which reproduces E9245
`cp-run-131` exactly.

## 3. The nine-page order and the staged stop moves

The order is E9228 `cp-run-119`/E9245 `cp-run-133`'s measured first-touch sequence with
the two already-mapped pages removed (E9237 §2 page table) [O]:

| N | page base | E9237 §2 rows on the page |
| ---: | --- | --- |
| 1 | `0xF3C11000` | 40 `G2_CLV_L0_R2`, 45, 46, 47 (the E9245 stop page) |
| 2 | `0xF3822000` | 0, 2, 8, 18, 34 (CAM L1) |
| 3 | `0xF3922000` | 1, 3, 9, 19, 35 (CAM1 copy) |
| 4 | `0xF3C22000` | 41, 48 (CLV L1) |
| 5 | `0xF3832000` | 4, 22, 36, 38 (CAM L2) |
| 6 | `0xF3932000` | 5, 23, 37, 39 (CAM1 copy) |
| 7 | `0xF3C32000` | 42, 43, 44, 49, 50 (CLV L2) |
| 8 | `0xF3580000` | 164..167 `G9_FOPD_R0..R3` |
| 9 | `0xF3582000` | 168..172 `G9_FOPD_W0..W4` |

Every run used the exact E9228/E9245 flag set
`--loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window
--cp-aif-window2 --cores 4 --timeout 40 --no-hmp-sample`, fail-closed (no
`--mmio-stop off`), with the snapshot `5ae477f3` [O]:

| N | Run | First stop | PC | Verdict |
| ---: | --- | --- | --- | --- |
| 0 | `cp-run-169-aif-family-0-control` | read `0xF3C11008` | `0x00B44894` | exit 2 (E9245 `cp-run-131` reproduced; no `cp-aif-family` in the command) |
| 1 | `cp-run-160-aif-family-1` | read **`0xF3822008`** | `0x00B44894` | exit 2 |
| 2 | `cp-run-161-aif-family-2` | read **`0xF3922008`** | `0x00B44894` | exit 2 |
| 3 | `cp-run-162-aif-family-3` | read **`0xF3C22008`** | `0x00B44894` | exit 2 |
| 4 | `cp-run-163-aif-family-4` | read **`0xF3832008`** | `0x00B44894` | exit 2 |
| 5 | `cp-run-164-aif-family-5` | read **`0xF3932008`** | `0x00B44894` | exit 2 |
| 6 | `cp-run-165-aif-family-6` | read **`0xF3C32008`** | `0x00B44894` | exit 2 |
| 7 | `cp-run-166-aif-family-7` | read **`0xF3580008`** | `0x00B44894` | exit 2 |
| 8 | `cp-run-167-aif-family-8` | read **`0xF3582008`** | `0x00B44894` | exit 2 |
| 9 | `cp-run-168-aif-family-9` | read **`0xF3480010`** | **`0x007744BC`** | exit 2 |
| 9 diag | `cp-run-170-aif-family-9-diag` | read `0xF3480010` | `0x007744BC` | exit 0 at the 20 s HMP dump |

Every stop from N = 1 to N = 8 is the `+0x8` read of the next listed page at the same
setter PC `0x00B44894`, i.e. one measured page per increment and no skip [O]. At N = 9
the port-family list is exhausted and the stop moves to `0xF3480010` (read) at
`0x007744BC`, the `0xF3480000` block initialiser of E9228 §3.1 / E9237 §6 — not the
`0xF5800818` family, because the image touches `0xF348` first [O]. No stop mismatched
the expected page, so no list adjustment was needed.

Exact command of the N = 1 model run (`cp-run-160`); N = 2..9 differ only in the rundir
and `--cp-aif-family N`, and the control passes `0`:

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-5ae477f3 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-160-aif-family-1 \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 1 \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin
```

Fail-closed receipt lines (`stderr.log`, after the usual `A6700GICDBG` GIC-debug
lines) [O]:

```
cp-run-169  a6700-cp: UNMAPPED read addr=0xf3c11008 size=4 val=0x0 pc=0x00b44894
cp-run-160  a6700-cp: UNMAPPED read addr=0xf3822008 size=4 val=0x0 pc=0x00b44894
cp-run-161  a6700-cp: UNMAPPED read addr=0xf3922008 size=4 val=0x0 pc=0x00b44894
cp-run-162  a6700-cp: UNMAPPED read addr=0xf3c22008 size=4 val=0x0 pc=0x00b44894
cp-run-163  a6700-cp: UNMAPPED read addr=0xf3832008 size=4 val=0x0 pc=0x00b44894
cp-run-164  a6700-cp: UNMAPPED read addr=0xf3932008 size=4 val=0x0 pc=0x00b44894
cp-run-165  a6700-cp: UNMAPPED read addr=0xf3c32008 size=4 val=0x0 pc=0x00b44894
cp-run-166  a6700-cp: UNMAPPED read addr=0xf3580008 size=4 val=0x0 pc=0x00b44894
cp-run-167  a6700-cp: UNMAPPED read addr=0xf3582008 size=4 val=0x0 pc=0x00b44894
cp-run-168  a6700-cp: UNMAPPED read addr=0xf3480010 size=4 val=0x0 pc=0x007744bc
```

## 4. Diagnostic (`cp-run-170`): page end state, boottime, next block

`--mmio-stop off`, N = 9, 20 s dump window, one HMP `pmemsave` per family page
(`--dump-mem 0xF3C11000:0x1000:cp-aif-family1` … `0xF3582000:0x1000:cp-aif-family9`;
`pmemsave` reads through the region's stored-word ops, so each dump is the page's own
state). The run ends at the 20 s HMP quit (exit 0, harness end, not guest success); the
first unmapped line is byte-identical to `cp-run-168`'s stop [O].

**Page contents** (4 KiB each, 1024 words) [O]:

| Page | Only non-zero word |
| --- | --- |
| `0xF3C11000` | `+0x8 = 0x00111100` |
| `0xF3822000` | `+0x8 = 0x00011111` |
| `0xF3922000` | `+0x8 = 0x00011111` |
| `0xF3C22000` | `+0x8 = 0x00010001` |
| `0xF3832000` | `+0x8 = 0x00101111` |
| `0xF3932000` | `+0x8 = 0x00101111` |
| `0xF3C32000` | `+0x8 = 0x00101111` |
| `0xF3580000` | `+0x8 = 0x00001111` |
| `0xF3582000` | `+0x8 = 0x00011111` |

Every other word of every page reads 0. The set bits are the same 4-bit port fields of
E9228 §4/E9245 §4 (fields 0..5 per port row, written with value 1); the composition is
[I] from that setter, the hardware meaning remains **[U]**. Plain storage answers the
guest's own writes exactly, and the first page's `0x00111100` matches E9245's
`cp-run-133` word for word [O].

**Boottime/klog window.** All 96 boottime strings are identical to E9245
`cp-run-133`'s except the position of the final `Exception detected from other core`
line (line 94 here vs line 96 there); through `tsk_init end` (line 87) the first 87
lines are byte-identical (`diff` empty), so the nine pages do not perturb the init
window [O]. The klog ends in the same known data abort of the diagnostic policy
(`DFSR 0x00000807`, `DFAR 0x00000000`, E9224 §4) and differs only in the wall-clock ADC
timeout values and one stack word, as the earlier diagnostics did [O].

**First-unmapped list** (64 distinct addresses) [O]. All nine family pages are gone from
the list; the first 20 are the `0xF3480000` block (E9228 §3.1, E9237 §6):

```
0xF3480010 0xF3480000 0xF3480070 0xF3480038 0xF3481004 0xF3481060
0xF3481040 0xF3481044 0xF3481048 0xF3481054 0xF3481050 0xF348103C
0xF3481038 0xF348108C 0xF348008C 0xF3480080 0xF3481448 0xF3483E2C
0xF3483E30 0xF3483E34 ...
```

The list ends with the E9228 §3.1/§9 later touches — `0xF382E008`/`0xF382F008`
(CAMTDL), `0xF3A2E804…`/`0xF3A2F804…`, `0xF3A58804`, and `0xF5800818` — i.e.
`0xF5800818` is the first touch *after* the whole `0xF348` block, not the immediate
next address. Per E9237 §8.3 the `0xF348` block is not mapped here: it reaches at least
`+0x3E34` with 0x1000-stride channel groups, so a 4 KiB window would fail closed at
`0xF3481004` and hide the structure.

Exact diagnostic command (`cp-run-170`; the nine `--dump-mem` windows are listed in
§4 above and in `summary.json`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-5ae477f3 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-170-aif-family-9-diag \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20 --dump-mem 0xF3C11000:0x1000:cp-aif-family1 \
  --dump-mem 0xF3822000:0x1000:cp-aif-family2 --dump-mem 0xF3922000:0x1000:cp-aif-family3 \
  --dump-mem 0xF3C22000:0x1000:cp-aif-family4 --dump-mem 0xF3832000:0x1000:cp-aif-family5 \
  --dump-mem 0xF3932000:0x1000:cp-aif-family6 --dump-mem 0xF3C32000:0x1000:cp-aif-family7 \
  --dump-mem 0xF3580000:0x1000:cp-aif-family8 --dump-mem 0xF3582000:0x1000:cp-aif-family9
```

## 5. Controls

| Run | `aif-window` | `aif-window2` | `cp-aif-family` | Result |
| --- | --- | --- | --- | --- |
| `cp-run-169` | on | on | 0 (no option) | exit 2 at `0xF3C11008` = E9245 `cp-run-131` |
| `cp-run-160` | on | on | 1 | exit 2 at `0xF3822008` |
| `cp-run-168` | on | on | 9 | exit 2 at `0xF3480010` |
| `cp-run-170` | on | on | 9 | diagnostic, first unmapped `0xF3480010` |

The count is the only difference between the fail-closed runs: with it at 0 the new
binary emits a `-M` option string byte-identical to E9245 `cp-run-131`'s (no
`cp-aif-family`) and reproduces its stop [O]. The family
pages are independent of the two booleans: the N = 1 stop is `0xF3822008`, the page after
the two boolean pages, never `0xF3C11008` [O]. Inertness where the guest does not reach a
page is inherited from E9228's control set; a separate family-only default-configuration
run was not made, so "family alone is inert without the timer IRQ" is **[I]** from the
guard being source-identical to the other windows', not a new measurement.

## 6. Limits

* The pages are plain storage. The hardware meaning of every word, including the
  `+0x8` field bits, is **[U]**; only the guest's own writes are answered. Any
  hardware-set status/run bit, clock-ack or error flag a later path might poll would
  read 0 and could spin; nothing in the recorded window polls these pages (E9228 §2.5
  for the CAM0 page, same API here).
* The port field's *effect* is not modelled: no image data moves, no interrupt is
  raised, the clock ids of E9228 §2.4 remain OS-level requests with **[U]** GIC INTIDs.
* The E9237 §8.3 rules are kept: no port "run" bit, no clock/port interrupt id, no
  treatment of the `0x019BFD8C` shadow as a register, no 4 KiB model of `0xF3480000`, and
  no Audio/HDMI/CEC naming.
* The diagnostic's continuation past `ADAM_BOOT` is the known data abort of the
  `--mmio-stop off` policy, not a boot success.
* The task name behind the AIF pass remains **[U]** (E9228 §2.4).
* The E9228 timing note about the default (no `cp-timer-irq`) configuration applies
  unchanged; every run here used the stable timer-IRQ configuration.

## 7. Files and tests

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (the `cp-aif-family` property,
`CP_AIF_FAMILY_PAGES`, `cp_aif_family_bases[9]`, the count-guarded creation loop, the
labeled `[O]/[A]` contract comment and the updated two-page comments),
`tools/research/a6700_cp_run.py` (`--cp-aif-family`, the machine option, `summary.json`
field `cp_aif_family`, docstring), `tests/test_a6700_cp_aif_family.py` (new).

`$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_aif_family
tests.test_a6700_cp_run -q`: **58 tests OK** (E9245's 50 plus 8). New tests:

* `test_default_command_is_byte_identical`, `test_family_zero_adds_nothing` — no
  `cp-aif-family` in the default command;
* `test_family_is_appended_after_the_two_windows` — the machine option ends
  `…,cp-aif-window=on,cp-aif-window2=on,cp-aif-family=3`, and the two booleans alone
  never add a family page;
* `test_range_is_enforced` — `build_cmd` refuses 10, and `main` refuses `10`/`-1` at
  argparse;
* `test_family_summary_field` — the real `run()` against a stub QEMU records
  `cp_aif_family = 3` and the machine option;
* `test_page_list_is_exactly_the_nine_measured_addresses` — source pin: the static array
  holds exactly the nine addresses in order, and `0xF3411000`/`0xF3511000`/`0xF3480000`
  are not in it;
* `test_pages_are_created_behind_the_count_check` — source pin: the creation uses
  `cp_aif_family_bases[i]` inside `for (… i < s->aif_family; …)`, the setter bounds the
  count, the property is registered, and the two literal `cp-aif` regions are still the
  only ones;
* `test_default_off_and_comment_cite_the_contract` — the source cites E9237 §8.2,
  E9245 and the no-wide-window rule.

Suite-wide knowledge-map/research-status registration failures caused by this new
evidence file are expected and are the owner-side registration job (add `"E9257"` to
`records` in `docs/map/sources/qemu-a6700.toml`, then `knowledge_map build` and
`render_research_status --write`); they are not fixed here because the shared map and
status documents are outside this change's file set. The full suite
(`~/qemu-a6700-build/venv/bin/python -m unittest discover -s tests -q`) ran **3,785
tests, 431 skipped, 9 failures + 1 error**; every failure is the map/status
registration of the unassigned evidence files — `9257-a6700-cp-aif-family.md` here and
`9256-a6700-dmatx-queue5.md` from a parallel change — not the CP machine or runner
(`tests.test_a6700_cp_aif_family` and `tests.test_a6700_cp_run`: 58 tests OK).

## 8. Next boundary

1. **`0xF3480010`** (read, PC `0x007744BC`; then `0xF3480000`, `0xF3480070`,
   `0xF3480038`, `0xF3481004`, `0xF3481060`, `0xF3481040…108C`, `0xF3481448`,
   `0xF3483E2C…`): the `0xF3480000` block of E9237 §6/E9228 §3.1. Per E9237 §8.3 it
   needs a measured per-register-group contract over at least 64 KiB — not a 4 KiB
   window, which would fail closed at `0xF3481004` on the first write.
2. After that block: `0xF382E008`/`0xF382F008` (CAMTDL), `0xF3A2E804…`/`0xF3A2F804…`
   (the 65th first-touch family), `0xF3A58804`, then **`0xF5800818`** (VPH/SYSV family).
3. Then `0xF34000A0/AC` (AIF control) and finally the diagnostic policy's data abort
   with `DFAR 0` at `ADAM_BOOT` (E9224 §4).
