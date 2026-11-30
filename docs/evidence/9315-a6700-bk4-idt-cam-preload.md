# E9315 - A6700 CP `CAM_INIT`: the `sabin/idt_cam.bin` preload at `0x09139000` opens the IDT TOP gate `0x17AF0D8`, and the `0x002F95A6` NULL read does not recur

Date: 2026-11-30. Three observer-free QEMU `sony-a6700-cp` runs (`tools/research/a6700_cp_run.py`,
SHA-256 `0f7d1dcd28b74e4a1c34669b028283d4901067866cc3bfc9771b604bab5660d3`) on the pinned snapshot
`qemu-system-aarch64-226a2520`, one read-only `mtools` extraction from the pinned `/system` FAT
image, and one HMP `pmemsave` dump of the CP BSS gate words. No camera, USB, SD, `/dev/mem`,
service mode, firmware write, or Ghidra call. No `git add`, commit or push by this round (the
orchestrator commits).

Labels: **[O]** observed (a klog/dump byte, a run receipt, a file byte, a command); **[O-neg]**
negative observation; **[I]** inference from [O]; **[A]** assumption or chosen value; **[U]**
unknown.

Builds on [E9312](9312-a6700-caminit-6c7b-overlay.md) (the 6C+7B overlay and the
`run-caminit-7b-01` receipt where `0x09139000` is zero), [E9313](9313-a6700-bk4-0x3d-producer.md)
(the block is the `/system` file `sabin/idt_cam.bin` placed at `0x8_09139000`),
[E9309](9309-a6700-bk4-idt-top-statemachine.md) (the IDT TOP gate `0x17AF0D8`, its only writer,
and the cached word `0x17AF0E0`) and [E9301](9301-a6700-bk4-item-7b-consumer.md) (the resolver
`0x002F9550`, the `FUN_005F278C` second gate, the `u16 0x003D` compare).

## Summary

- **The preload opens the gate.** A run with the E9312 6C+7B overlay **plus**
  `cp-preload=0x9139000=<sabin/idt_cam.bin>` dumps `0x17AF0D8 = 1` (the IDT TOP mode gate) and
  `0x17AF0E0 = 0xB03B003D`, which is exactly the first word of `idt_cam.bin` (`3d 00 3b b0`).
  Both globals have a single writer (E9309 section 5): the gate writer is `0x2F94AC` and the
  cached-word writer is `0x2F95B0`, the `0x7B` resolver. So the resolver ran, the window row 1
  match produced `P = 0x09139000`, `FUN_005F278C` accepted `P`, and `u16[P] == 0x003D` returned 1
  [O].
- **No new data abort.** The guest klog has no exception report and no register dump in a 20 s
  run or a 40 s run; in particular no `pc: 0x002f95a6` line and no `0x2f95` byte in `stderr.log`
  [O-neg]. The first fail-closed UNMAPPED access is still the CAM0 RdcL0 write `0xF3410158` at PC
  `0x0076CA86`, byte-identical to every E9300/E9312 baseline [O]. `CAM_INIT` no longer aborts at
  the `0x7B` check.
- **Control is fail-closed.** The same command without the `idt_cam.bin` preload dumps
  `0x17AF0D8 = 0`, `0x17AF0E0 = 0` and a zero `0x09139000` page [O]. Because a failed
  `FUN_005F278C` would send `P` to NULL and fault at `0x2F95A6` (the E9300 6C-only symptom), the
  control's absence of that fault is itself evidence that the walk accepts `0x09139000`; only the
  content (`0x003D`) differs between the two arms [I].
- **New stop.** There is no guest fault. All three runs end on the runner's own dump-then-HMP-quit
  condition (`dump_klog` sends `quit` after the `pmemsave`), at wall 20.9 s / 40.7 s / 20.9 s,
  `exit_status 0`, verdict `exited` [O]. With `--mmio-stop off` the RdcL0 line is logged and the
  run continues. H21 is respected: no blanket timeout fired and no head-freeze watcher was needed;
  the end condition is the runner's dump/quit [O].
- **Verdict: the `0x7B` consumer is satisfied.** The complete input pair named by E9313 is
  confirmed at runtime: the 6C+7B overlay (`V = 0x8_09139000`) plus the preload file. Gate = 1 at
  both 20 s and 40 s [O]. Whether the whole `CAM_INIT`/`Init_Biz` sequence completes is not
  directly observed (the CP klog has no completion marker); it is not contradicted: no abort
  appears through 40 s [U/I].

## 0. Scope, tool attribution, and what was not run

| Question | Answered by | Result |
| --- | --- | --- |
| Is `sabin/idt_cam.bin` extractable from the pinned FAT image? | `mdir`/`mcopy` on `nflasha3.bin` [O] | yes, 167,312 B, pinned hash matches E9313 |
| Does the preload reach CP DRAM and survive to the dump? | run-idtcam-01 `p09139000.bin` + HMP dump [O] | yes, byte-equal to the file's first 4096 bytes |
| Did the `0x7B` resolver run and return 1? | run-idtcam-01 `gate.bin` [O] | yes: `0x17AF0D8 = 1`, `0x17AF0E0 = 0xB03B003D` |
| Did the `0x002F95A6` NULL read recur? | klog/strings/stderr of all three runs [O-neg] | no |
| Is the outcome content-dependent? | run-idtcam-ctl-01 (no preload) [O] | yes: gate stays 0, page zero |

Not run: no Ghidra query (the resolver, gate writer, cached-word writer and `FUN_005F278C`
semantics are cited from the pinned E9301/E9309 byte scans and decompiles, not re-derived here);
no `knowledge_map build` (the orchestrator runs it); no camera/USB/SD/`/dev/mem`/service mode; no
firmware write.

## 1. Inputs and identities (SHA-256)

| Input | Size | SHA-256 | Role |
| --- | ---: | --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` | CP image |
| `artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-6c7b-mapB.bin` | 2,351,065 | `3b6c1c4dcc8ddb91b30df25462bed182bd17bc2eb7bec3aa2cf50944b77d729e` | 6C+7B overlay (E9312) |
| `artifacts/a6700-boot/analysis/idt-cam-preload-9315/idt_cam.bin` | 167,312 | `a418791bdaabde26582ff1ce3e3d2c68beb9282ba7da91d1ec14be73cd3d485b` | the `0x003D` block, extracted read-only (git-ignored) |
| `artifacts/a6700-boot/cp-fw/DmmCfg.bin` | 43,972 | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` | preload at `0x09A08E00` |
| `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520` | 33,972,000 | `226a2520c8f78dfb1d9dc206b1678d217a29d25f9a6b2ea60ad6510e1983b9b1` | QEMU binary (`QBIN`) |
| `artifacts/a6700-boot/images/nflasha3.bin` | 32,762,880 | `19ea9c502eac74558cf296a02c3a78e555b6575929aff0e1ab7a72fbaf4602ed` | `/system` FAT source |
| `artifacts/a6700-boot/cp-fw/tomco.txt` | n/a | `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` | machine input |
| `.../analysis/cp-loader-exec/rec-table.bin` | n/a | `752c323149fa7259a9a00c2251f68d313164c645000108f72d78e9ca89d857c8` | preload `0xFE040050` |
| `.../analysis/cp-loader-exec/bksb.bin` | n/a | `933093817ce63fc153225392cd4945cf5abf60be955e612b2bfb22eecae0a534` | preload `0xFE048800` |
| `artifacts/a6700-boot/cp-fw/loader_spi.bin` | n/a | `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` | preload `0xFE049000` |
| `artifacts/a6700-boot/cp-fw/MIS.bin` | n/a | `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` | preload `0xFE080000` |
| `tools/research/a6700_cp_run.py` | n/a | `0f7d1dcd28b74e4a1c34669b028283d4901067866cc3bfc9771b604bab5660d3` | runner |
| `tools/research/a6700_cp_backup_overlay.py` | n/a | `8dfa92b4a20297a412984fd3d2dd7b04dfd44b0b7260bfc73f4692d2a2a5d8d1` | overlay pin check |

The extracted file is git-ignored under `artifacts/` and is **not** committed (E9313 leaves it
outside the repository too). Its header is `3d 00 3b b0 42 34 1f 00 ...`; the first halfword is
`0x003D` [O].

Run receipts (git-ignored):

| Run | Role | `summary.json` | `gate.bin` | `p09139000.bin` | `klog.bin` |
| --- | --- | --- | --- | --- | --- |
| `.../analysis/run-idtcam-01` | experiment, dump after 20 s | `9f87de32ad20427a1ff49b4b90a13c1f936531fcd39a81b08db45f9e565458f5` | `28964bee32a2cfb423335d33e65548dc1e4586736be36ddba8667d3eacc038a0` | `1d6534d2f243e4db90ee1718cceed7179e9231d971eb23a17ee5a4cc2088a2d1` | `55ff605d970b3c6f9f11365f2af90bbf934353f493f0abe38aba96d1877a0997` |
| `.../analysis/run-idtcam-02` | experiment, dump after 40 s | `21c01693f558cc079e90ca3dd9ba64c6a293fe813fc8273c5c897639a1bd725d` | `28964bee32a2cfb423335d33e65548dc1e4586736be36ddba8667d3eacc038a0` | (not dumped) | `560562bb1edbb8e795eeecca2c2d56e229711e298a249ac9beca40f285181760` |
| `.../analysis/run-idtcam-ctl-01` | control, no preload, dump after 20 s | `19db8875dbbdfc94bc543df97a717d0c34755a4e2ed22ad5fb35e291efb703d7` | `65783b145958797ecdb03bdec75a464bfc605679ef7cae51b465755805725642` | `ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7` | `1aa36b67cf19187a13b3122769b195d2f0ffdccbab195b891624b3fcb985c874` |

The two `gate.bin` files of the experiment arms are byte-identical (`28964bee…`); `p09139000.bin`
of the experiment is byte-equal to the first 4096 bytes of `idt_cam.bin` [O, `cmp`]. The control's
`p09139000.bin` (`ad7facb2…`) is 4096 zero bytes and its hash equals the E9312
`run-caminit-7b-01/p09139000.bin` [O].

## 2. Flag set and command

The machine flags reproduce E9300 table 3 / E9312 exactly (same `-M sony-a6700-cp,...` string
except the 6th preload and the `--dump-mem` windows). Command (exact, for run-idtcam-01):

```sh
cd "$(git rev-parse --show-toplevel)"
export QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520
~/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/analysis/run-idtcam-01 \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2 \
  --cp-aif-family 9 --cp-f348-window --cp-zpd-window --cp-camtdl-window --cp-tdlaif-ports 3 --cp-camtdl-ports 5 \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --preload 0x9139000=artifacts/a6700-boot/analysis/idt-cam-preload-9315/idt_cam.bin \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off --dump-klog --dump-after 20 \
  --cp-backup-overlay artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-6c7b-mapB.bin \
  --cp-backup-overlay-sha256 3b6c1c4dcc8ddb91b30df25462bed182bd17bc2eb7bec3aa2cf50944b77d729e \
  --dump-mem 0x9139000:0x1000:p09139000 --dump-mem 0x17AF0D0:0x20:gate
```

`run-idtcam-02` is identical except `--dump-after 40 --timeout 50` and only
`--dump-mem 0x17AF0D0:0x20:gate` (no page dump). `run-idtcam-ctl-01` is identical to
`run-idtcam-01` except the `0x9139000=...` preload is omitted. The `summary.json` `command`
arrays record the exact `-M` string; the only `-M` difference between arms is the trailing
`cp-preload` entry [O].

The 6th preload target `0x9139000` is CP DRAM, not inside the CP image
(`0x00108000..0x012182B8`), so the runner places it as a reset-time blob after the image and
Backup [O, runner docstring; E9311 section 6]. The page dump proves it survives the guest's own
init to the dump instant [O].

## 3. The decisive dumps

`gate.bin` is the 32-byte window `0x17AF0D0..0x17AF0EF`. The E9309 globals sit inside it [O]:

| Offset | Address | run-idtcam-01 (preload) | run-idtcam-ctl-01 (control) | Meaning (E9309) |
| --- | --- | --- | --- | --- |
| `+0x00` | `0x17AF0D0` | `0x00000000` | `0x00000000` | - |
| `+0x04` | `0x17AF0D4` | `0x00000000` | `0x00000000` | - |
| `+0x08` | `0x17AF0D8` | **`0x00000001`** | `0x00000000` | IDT TOP mode gate (`== 1` required) |
| `+0x0c` | `0x17AF0DC` | `0x00000000` | `0x00000000` | IDT TOP state |
| `+0x10` | `0x17AF0E0` | **`0xB03B003D`** | `0x00000000` | 32-bit word read at `P` |
| `+0x14` | `0x17AF0E4` | `0x00000000` | `0x00000000` | last command |
| `+0x18` | `0x17AF0E8` | `0x007D82D1` | `0x007D82D1` | exit-callback slot 0 |

Hex (experiment, `gate.bin` SHA `28964bee…`):

```text
00000000: 0000 0000 0000 0000 0100 0000 0000 0000
00000010: 3d00 3bb0 0000 0000 d182 7d00 0000 0000
```

`0xB03B003D` is `idt_cam.bin`'s first 4 bytes `3d 00 3b b0` read little-endian [O]. E9309
section 5 pins the cached-word writer as `0x2F95B0` (the resolver's `ldr r1,[P]; str r1,[0x17AF0E0]`
tail) and the gate writer as `0x2F94AC` only, so both globals prove the resolver executed and
returned 1 [I from E9309's ownership byte scans].

`p09139000.bin` (experiment) begins `3d 00 3b b0 42 34 1f 00 06 00 10 40 50 09 00 00` and is
byte-equal to `idt_cam.bin[:4096]` (`cmp` exit 0) [O]. The control page is all zero [O-neg].

## 4. The `0x002F95A6` NULL read does not recur

- [O-neg] `klog.bin` (experiment) has 481 non-zero bytes, last non-zero at `0x1E6`; it holds only
  the early boot lines (`Initialize kprint log`, `FirmVer`, four `start_task>`, the `BACKUP READ
  ERROR`, `uipc_*`, and the two `[ADC_DEBUG]` pairs). It has **no** `Snapshot Debug Image Saved`,
  no `[register dump]`, no `pc: 0x002f95a6`, no `[Exception Syndrome]`. The E9300 6C-only baseline
  `run-caminit-03-ovl-mapb/klog.bin` has 2,150 non-zero bytes and ends with the full register dump
  at `pc: 0x002f95a6` [O].
- [O-neg] `stderr.log` has zero occurrences of `2f95` (case-insensitive) and zero `IDT` lines in
  every arm; the run's `stop` field is the first UNMAPPED access, not a CPU exception.
- [O] The first UNMAPPED access is
  `a6700-cp: UNMAPPED write addr=0xf3410158 size=4 val=0x1 pc=0x0076ca86` and the last is
  `... write addr=0xf3510000 ... pc=0x0076d16a`; there are 64 UNMAPPED lines in all arms and the
  full lists of run-idtcam-01 and run-idtcam-ctl-01 are byte-identical (`diff` empty). This is the
  CAM0 RdcL0 group (E9291/E9312), a fail-closed MMIO log line under `--mmio-stop off`, not the run
  end.

So the `0x7B` check reached its verdict without faulting. In the experiment the verdict is 1
(section 3); in the control it is 0 (section 3) and the failure is the logged, non-faulting
`[IDT] : Init NG` tail (E9301 section 2) [I].

## 5. Control: the content, not the mapping, is what opens the gate

The control (`run-idtcam-ctl-01`) is the exact experiment command without the `idt_cam.bin`
preload. It dumps `0x17AF0D8 = 0` and `0x17AF0E0 = 0`, and its `0x09139000` page is 4096 zeros
[O]. Nothing else differs: the overlay, the base, the flag set and the first-UNMAPPED list are the
same [O]. Therefore:
- the DRAM resets to zero, so the preload file is the only source of the `0x003D` halfword [O];
- a zero page leaves the gate closed and does **not** fault, which requires the `FUN_005F278C`
  second gate to have accepted `P = 0x09139000` in the control too. Had it returned 0, the
  resolver's `ldr r1,[r0]` at `0x2F95A6` would have run (the E9300 6C-only fault) [I].
- The E9312 `run-caminit-7b-01` (same overlay, no preload) gives the same control result; this
  round re-runs it fresh with the gate window added [O].

This answers the brief's sub-questions: (a) the NULL read stays gone [O-neg]; (b) the page is read
and its first halfword is `0x003D` [O]; (c) `FUN_005F278C` accepts `P` [I, from (a)+(control)+(b)]; (d)
the gate `0x17AF0D8` becomes 1 [O]; (e) the `0x7B` check returns 1 and `CAM_INIT` proceeds past it
(section 6) [O/I].

## 6. The new stop / end condition (H21)

There is no new guest abort within either observation window:

- `run-idtcam-01` dumps at 20 s; `klog.bin` is the early-only buffer (section 4), so no data abort
  occurred before the dump [O-neg].
- `run-idtcam-02` dumps at 40 s; `0x17AF0D8` is still 1 and `0x17AF0E0` still `0xB03B003D`, and
  `klog.bin` is still the early-only buffer (481 non-zero bytes, last `0x1E6`) [O]. Its
  `boottime.strings.txt` gains one line over the 20 s arms (`1: 2F0 E ADAM_BOOT`), showing the init
  sequence advanced to the end of `ADAM_BOOT`; the first-UNMAPPED list is still the 64 RdcL0-group
  accesses [O].
- The runs end on the runner's own condition, not a blanket timeout: `dump_klog` sends `quit` on
  the private HMP socket after the `pmemsave`, so QEMU exits. Wall times: 20.930 s (run-idtcam-01),
  40.716 s (run-idtcam-02), 20.920 s (control); `exit_status 0`, verdict `exited` in all three [O].
  The wall time tracks `--dump-after`, which is why the wall difference is ≈ 20 s [O].
- `--mmio-stop off` is required for this path: the first UNMAPPED access (the RdcL0 group) happens
  before the `0x7B` check, so with `--mmio-stop on` the run would stop early. [O, E9312 section 3]

H21 discipline: no generic head-freeze watcher is applicable to a CPU instruction stream, and no
blanket `--timeout` fired (all runs exited before their 45/50 s ceilings) [O]. Virtual t is not
exposed by this runner's `summary.json`; the observation is bounded by the `pmemsave`-then-quit
window, and the guest's own progress markers are `boottime.strings.txt` [U for a numeric virtual
t; the record does not invent one].

## 7. Verdict

**The IDT TOP `0x7B` SA-version consumer is satisfied by the E9313 input pair at runtime.** [O]
With the 6C+7B overlay and `sabin/idt_cam.bin` preloaded at `0x09139000`, the resolver reads
`0x003D` at `P`, `FUN_005F278C` accepts `P`, and the gate `0x17AF0D8` becomes 1; the cached word
`0x17AF0E0` is the `idt_cam.bin` header word. [O-neg] The `0x002F95A6` NULL read of E9300/E9312
does not recur in a 20 s or a 40 s window, and no new data abort appears. The control without the
preload stays gate-closed with the same `0x003D`-less page. `CAM_INIT` no longer stops at the
`0x7B` check; where it next stops is not observed because no stop occurred and the run was ended by
its dump/quit window. Whether the whole `Init_Biz` sequence then completes is [U] but not
contradicted: by 40 s the init log reaches `ADAM_BOOT` end with no exception.

## 8. Checks

Focused tests (unchanged modules; the record adds no code):

```text
$P -m unittest tests.test_knowledge_map tests.test_a6700_cp_run -q
```

The extraction and page equality checks (read-only):

```text
cmp <(head -c 4096 run-idtcam-01/p09139000.bin) <(head -c 4096 idt-cam-preload-9315/idt_cam.bin)   # exit 0
cmp <(grep UNMAPPED run-idtcam-01/stderr.log) <(grep UNMAPPED run-idtcam-ctl-01/stderr.log)        # exit 0
```

## 9. Commands

```sh
cd "$(git rev-parse --show-toplevel)"
mdir -i artifacts/a6700-boot/images/nflasha3.bin ::/sabin
mcopy -o -i artifacts/a6700-boot/images/nflasha3.bin ::/sabin/idt_cam.bin \
      artifacts/a6700-boot/analysis/idt-cam-preload-9315/idt_cam.bin
shasum -a 256 artifacts/a6700-boot/analysis/idt-cam-preload-9315/idt_cam.bin   # a418791b...
xxd -l 32 artifacts/a6700-boot/analysis/idt-cam-preload-9315/idt_cam.bin       # 3d 00 3b b0 ...

export QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520
P=~/qemu-a6700-build/venv/bin/python
# experiment (section 2), then its 40 s repeat and the no-preload control
xxd artifacts/a6700-boot/analysis/run-idtcam-01/gate.bin
xxd artifacts/a6700-boot/analysis/run-idtcam-02/gate.bin
xxd artifacts/a6700-boot/analysis/run-idtcam-ctl-01/gate.bin
xxd -l 32 artifacts/a6700-boot/analysis/run-idtcam-01/p09139000.bin
shasum -a 256 artifacts/a6700-boot/analysis/run-idtcam-*/*.json
grep -ci '2f95\|IDT' artifacts/a6700-boot/analysis/run-idtcam-01/stderr.log
$P -m unittest tests.test_knowledge_map tests.test_a6700_cp_run -q
```

Not run: no Ghidra call, no `knowledge_map build`, no camera/USB/SD/`/dev/mem`, no service mode,
no firmware write.

## 10. Limits

- Model result, not device behaviour. `0x09139000` is a model address supplied by a preload; no
  claim is made that the retail loader places `idt_cam.bin` there, or that the retail unit reaches
  this check with a real value (E9313 section 5, E9311 Q1 stay [U]). The manifest is a volume
  structure; its consumption by the shipped loader is [U].
- The gate/`0x003D` ownership and the resolver semantics are E9301/E9309's pinned byte scans and
  decompiles, not re-derived this round. No Ghidra call was made.
- The `FUN_005F278C` acceptance of `0x09139000` is inferred from the absence of the `0x2F95A6`
  fault plus the gate/`0x003D` result, not from a page-table read [I] (E9309 Q3/E9311 Q3 remain
  [U] at the table level).
- The run's end is the runner's `pmemsave`-then-`quit` window, so "no abort by 40 s" is bounded by
  that window; a fault after the dump instant is not excluded [U]. No numeric virtual t is exposed.
- The CP klog buffer is a fixed 128 KiB window at `0xE0000` and shows only early boot lines in the
  non-faulting arms; the CP's own `[IDT]` log sink is [U] (E9312 section 5), so "no `[IDT]` line"
  is not used as a positive statement, only the gate/cached-word dump is.
- The snapshot carries the E9299 build caveat (an uncommitted AP-side edit owned by another
  agent); these claims depend only on `sony-a6700-cp.c` (E9299 section 2, E9300 section 1).

## 11. Next boundary

The `0x7B` consumer is closed at the runtime level: gate = 1 from the pinned file. The open question
is what `CAM_INIT`/`Init_Biz` does next now that the check passes. A run that is **not** cut at a
`dump-after` instant would need an end condition that is the guest's own (a data abort, or a
`--mmio-stop on` first unmapped access after the check), or the IDT TOP state machine's first
`IdtTopSetStateCommand` (post-init service) would show the gate in use. Until such a receipt exists,
the honest statement is: the check passes, no abort is observed, and completion is [U].
