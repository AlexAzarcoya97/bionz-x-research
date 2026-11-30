# E9300 - A6700 CP `CAM_INIT`: the `0x00FA006C` overlay passes both gates for that item; the abort moves to the sentinel resource `0x00FA007B`

Date: 2026-11-30. Simulator only: QEMU `sony-a6700-cp` (snapshot `226a2520`, the E9299 binary) on
the measured `cpapp-b.bin`. No camera, USB, SD, `/dev/mem`, service mode, or firmware write.
Labels: **[O]** observed (a klog, a dumped byte, a disassembly, a receipt, a test); **[I]**
inference from [O]; **[A]** assumption or chosen value; **[U]** unknown.

**Result in one paragraph.** The overlay of E9297 option A works for item `0x00FA006C`. In the
mapB baseline, the store `str r1,[r0]` at `0x0044C536` no longer goes to NULL: the translated
pointer `0x80000000` is stored into the object (`0x0196F0E4`), and the value `0x400` lands in RAM
at `0x80000000` (two repeated runs). The second gate therefore passed for this address in the
model. `CAM_INIT` still aborts, but at a different site: a NULL **read** at `0x002F95A6`, in a
resolver for the next sentinel resource **`0x00FA007B`**, which has the same class of fault.
The acceptance row "no `CAM_INIT` abort" is **not** met. The fault class is not closed; the next
input is a separate question (section 6).

## 0. Deviation from the brief: base is mapB, not stock

The brief asked for an overlay of the stock `Backup.bin`. Measured first: the **stock base does
not reach `CAM_INIT`**. Both the stock control and the stock overlay abort earlier, in `INIT1`
(tid `0x10D`, DFSR `0x007`, DFAR 0, PC `0x00C0135E`), and no RdcL0 write is reached (section 3,
runs 00 and 01). The base that reaches `CAM_INIT` is `Backup-mapB.bin`, which E9218 section 1
defines as the stock file with 8 bytes at file `0x70364` changed from `{0x110C4000, 4}` to
`{0x09A08E00, 8}`. Every CP run since E9218 uses it, and the E9297 reference run (`cp-run-251`)
used it. So the overlay is derived from mapB. The stock-based overlay is kept as receipt run 01 and
is not the test of the fix.

## 1. Inputs and identities

| Input | SHA-256 | Role |
| --- | --- | --- |
| `artifacts/a6700-boot/run/fat/Backup.bin` (stock) | `63a1f044ff435c8cf8401233ec93828c19fd846676ec833b1a4c3215f8a25823` | measured stock; unchanged after every step [O] |
| `artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin` | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` | baseline for CP runs (E9218); unchanged [O] |
| `artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-mapB.bin` | `ccb63c7bca11770f044934ccb52692bdc3df49598b6d62ba2d052933e867144e` | **the overlay** (git-ignored under `artifacts/`) |
| `artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay.bin` | `1045edd2549af307f6b19e1c9f7e5bbacd5aeed25e80a6295f924068d3aaab76` | stock-based overlay (run 01 receipt only) |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` | CP image (E9297 section 1) [O] |
| `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520` | `226a2520c8f78dfb1d9dc206b1678d217a29d25f9a6b2ea60ad6510e1983b9b1` | QEMU binary (E9299 section 2) |

**Build caveat [O]:** the snapshot was built from the working tree at E9299 time, which held an
uncommitted AP-side edit of `sony-a6700.c` owned by another agent (E9299 section 2). The CP-side
claims depend only on `sony-a6700-cp.c`. No build was run for this record.

## 2. Overlay: helper, flag, pin

**Helper** `tools/research/a6700_cp_backup_overlay.py` (commits `c693ca70`, `994c9420`):

- `make --base <path> --out <path>` (default base mapB, default out
  `analysis/caminit-overlay/Backup-caminit-overlay-mapB.bin`). Accepts only a measured base
  (stock or mapB). Refuses a payload that is not the all-ones sentinel, a record that is not type
  8, a missing BK4 header at offset 0, an existing output, and an output path that is a measured
  base. It writes with an exclusive create and checks that **exactly 8 bytes** differ.
- Changed record: module `0xFA`, item `0x6C`, record bytes `00 00 d4 d8 06 08`, `off24 0x6D8D4`,
  type 8. Payload `ff*8` → `00 00 00 00 05 00 00 00` (`V = 0x5_00000000`) [O].
- `check <backup>` prints the item's `V` and its window hit against the four records at `0xCD0960`
  read from the CP image. Static only.

```text
base    sha256 dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e  mapB (E9218)
overlay sha256 ccb63c7bca11770f044934ccb52692bdc3df49598b6d62ba2d052933e867144e
changed offset 0x6d8d4 length 8 (record 00 00 d4 d8 06 08 type 8): ff ff ff ff ff ff ff ff -> 00 00 00 00 05 00 00 00
```

`cmp -l` of mapB against the overlay lists exactly the 8 bytes at 1-based offsets 448725..448732
(0-based `0x6D8D4..0x6D8DB`) [O].

Static check [O]:

```text
mapB:    item 0xFA6C ... off24 0x6d8d4 type 8 payload ff ff ff ff ff ff ff ff V=0xffffffffffffffff
         window: none -> FUN_0044C4D0 takes the NULL path (str r1,[r0]) at 0x0044C536
overlay: item 0xFA6C ... off24 0x6d8d4 type 8 payload 00 00 00 00 05 00 00 00 V=0x0000000500000000
         window: 0 -> 0x80000000; NULL path not taken by this resolver
```

**Runner** `tools/research/a6700_cp_run.py` (commit `42cd806f`): `--cp-backup-overlay PATH` with
`--cp-backup-overlay-sha256 HEX64`. Both are required together. The pin must be 64 lowercase hex
and must match the file. The overlay must not be a measured base and must not contain `,` or `;`.
It cannot be combined with `--backup`. Every refusal happens before the run directory is created.
Default off: the default command is unchanged. `summary.json` records `cp_backup_overlay` and
`backup_sha256` (the overlay hash) [O].

## 3. Runs

Flag set (E9281 section 12 / E9299 section 3, RdcL0 count 0 = the default):

```text
--loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2
--cp-aif-family 9 --cp-f348-window --cp-zpd-window --cp-camtdl-window --cp-tdlaif-ports 3
--cp-camtdl-ports 5 --preload 0x9a08e00=DmmCfg.bin --preload 0xfe040050=rec-table.bin
--preload 0xfe048800=bksb.bin --preload 0xfe049000=loader_spi.bin --preload 0xfe080000=MIS.bin
--cores 4 --timeout 45 --no-hmp-sample --mmio-stop off --dump-klog --dump-after 20
[--dump-mem 0x80000000:0x1000:ram80000000] [--dump-mem 0x0196F000:0x1000:caminit-obj] (runs 04, 05)
```

All runs: `QBIN=…/qemu-system-aarch64-226a2520`, exit 0, verdict `exited`, under
`artifacts/a6700-boot/analysis/`. Runs 02 to 05 print the same first `UNMAPPED write
addr=0xf3410158 … pc=0x0076ca86` line as E9299's control (with `--mmio-stop off` the line is logged
and the run continues) [O]. Runs 00 and 01 print no `UNMAPPED` line [O].

| Run | Base | Overlay | First exception in klog | Notes |
| --- | --- | --- | --- | --- |
| `run-caminit-00-ctl-stock` | stock | no | `INIT1` (tid `0x10D`), DFSR `0x007`, DFAR 0, PC `0x00C0135E` | control; stock aborts before `CAM_INIT` |
| `run-caminit-01-overlay` | stock | stock-based | `INIT1`, identical to run 00 | overlay on stock: no change to the abort |
| `run-caminit-02-ctl-mapb` | mapB | no | `CAM_INIT` (tid `0x9A`), DFSR `0x807` (write), DFAR 0, PC `0x0044C536`, `r1 = 0x400` | **reproduces E9297** |
| `run-caminit-03-ovl-mapb` | mapB | mapB overlay | `CAM_INIT`, DFSR `0x007` (read), DFAR 0, PC `0x002F95A6`, `LR 0x002F9591` | `0x0044C536` no longer aborts |
| `run-caminit-04-ctl-obj` | mapB | no | `CAM_INIT`, DFSR `0x807`, PC `0x0044C536` | control repeat with object and RAM dumps |
| `run-caminit-05-ovl-obj` | mapB | mapB overlay | `CAM_INIT`, DFSR `0x007`, PC `0x002F95A6` | overlay repeat with object and RAM dumps |

Failed attempts kept as receipts [O]: `run-caminit-00-control-stock` (the first control attempt)
stopped in `AF_UNIX` `hmp.sock` path creation (path longer than 104 bytes; the run directory name was
too long), has no `summary.json`, and left no QEMU process. The run was repeated as
`run-caminit-00-ctl-stock`.

### 3.1 Memory evidence (runs 02 to 05)

| Address | Run 02 (control) | Run 03 (overlay) | Run 04 (control) | Run 05 (overlay) |
| --- | --- | --- | --- | --- |
| `0x80000000` (4 bytes, LE) | not dumped | `0x00000400` | `0x00000000` | `0x00000400` |
| `0x0196F0E4` (`param_1->ptr`, `r8+4`) | not dumped | not dumped | `0x00000000` | `0x80000000` |

`0x0196F0E0` (`r8`) is the object in the E9297 dump; `0x0196F0E4` is the `str.w r0,[r8,#4]` slot at
`0x0044C532` [O: E9297 section 3]. The dumps come from `--dump-mem` at 20 s; they match the
klog-stated PC, which is stable after the exception monitor halts the CPU [I].

## 4. Second gate: outcome

E9297 section 6 asked whether `FUN_005F278C` (the page-table walk, returning 0 on failure)
accepts `0x80000000`. **Measured in this model: yes, for this address.**

- [O] The pointer stored at `0x0196F0E4` is `0x80000000`. In the match path, the value stored at
  `0x0044C532` is the result of `FUN_005F278C` (E9297 section 3). A failed walk would store NULL
  (the control, run 04, shows that path). So the walk returned `0x80000000` [I].
- [O] The store `*(0x80000000) = 0x400` completed in RAM (runs 03 and 05). The `0x44C536` store
  is the only writer of `0x400` in the path [I].
- [U] The walk's internals (TTBR, the bit-2 attribute of `local_14`) are not observed. The klog
  register dump has no CP15 state, and no page-table dump was taken. The answer rests on the
  stored-pointer result, not on a direct table read.

## 5. The next fault: sentinel resource `0x00FA007B`

The run-03/05 PC `0x002F95A6` is not `FUN_0044C4D0`. Disassembled with capstone from `cpapp-b.bin`
(file offset = VA − `0x108000`; Ghidra has no function at this address). Not named in Ghidra; the
names below are this record's labels:

- **Caller** `0x002F946C` (`push {r4,r5,r6,r7,lr}`): `movs r0,#0x7B; movt r0,#0xFA` (resource
  **`0x00FA007B`**), `bl 0x00BCCEDA` at `0x002F9496` (the resource read, as for `0x6C`), then
  `bl 0x002F9550` at `0x002F949E` with the 64-bit value in `r1:r0`. Return `0x002F94A3` is in the
  fault stack dump [O].
- **Resolver** `0x002F9550`: the same four-record window loop on `0xCD0960` (`movw r2,#0x960;
  movt r2,#0xcd`; `ldrd` of src and len), and a match calls `0x005F278C` at `0x002F95BE`. On no
  match: `bl 0x1531A0` (log; `LR = 0x002F9591` at the fault, matching the dump) at `0x002F958C`,
  `b 0x002F95A4`, `movs r0,#0` at `0x002F95A4`, and **`ldr r1,[r0]` at `0x002F95A6`** [O].
- The fault is a NULL read: DFSR `0x007` (WnR clear), DFAR 0. In the dump `r1 = 0xFFFFFFFF` is the
  high word of the sentinel `V`, which matches `0xFFFFFFFF_FFFFFFFF` [O: the dump].
- **Record for `0x00FA007B`** in mapB: `00 00 4c d9 06 08`, `off24 0x6D94C`, type 8, payload
  `ff*8` (sentinel) [O, `locate_item`].

So the abort is the same class as `0x6C` (sentinel → no window → log → NULL), for a second resource.

## 6. Open questions and next boundary

- **Q1 [U] (unchanged from E9297):** the retail unit's value for `0x6C` and `0x7B`. The captured
  mapB is the only file measured; the internal flash (`B:/`) is excluded (AGENTS section 2).
- **Q2 [U]:** the value for `0x7B`. No value is chosen here. Overlaying `0x7B` with a guessed value
  would be a fabricated resource (AGENTS section 4), so it is not done. A correct next step needs
  the item's consumer contract (what `0x7B` must point at) or a retail map-A dump.
- **Q3 [I]:** other sentinel items in module `0xFA` (E9297 found 202 of 394 type-8 payloads at `-1`,
  including `0x179`, `0x17A`, `0x17C`, `0x17D`) may fault the same way. Not enumerated here.
- **Q4 [U]:** whether the retail CAM_INIT also meets `0x7B` as a sentinel (E9297 Q1).

**Next boundary:** `CAM_INIT` aborts at `0x002F95A6` in resolver `0x002F9550` for `0x00FA007B`,
after `0x0044C536` has stored `0x400` to `0x80000000` [O]. Any further overlay needs a decided
value and its contract (section 6, Q2), not an automatic mapping.

## 7. Tests

`tests/test_a6700_cp_backup_overlay.py` (commits `ed8ce4c1`, `4fa39de7`): 24 tests, all passing.
The helper tests use synthetic BK4 and CP buffers under `artifacts/tests/`; the real Backup and CP
image are not read by the tests. Output of the final focused run (section 8, `-q` with the rdcl0
and runner modules: 87 tests, OK; the usage text is the expected stderr of the existing
`--mmio-stop maybe` negative test, as in E9299).

Count correction [O]: commit `4fa39de7` says "23 tests unchanged in count". After the
`test_measured_bases_are_the_stock_and_mapb_backups` addition the module has 24 tests. The commit
message is not amended (no history rewrite).

## 8. Commands

```sh
P=$HOME/qemu-a6700-build/venv/bin/python
$P -m tools.research.a6700_cp_backup_overlay make            # base mapB, out ...-mapB.bin
$P -m tools.research.a6700_cp_backup_overlay check artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin
export QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/analysis/run-caminit-03-ovl-mapb \
  "${COMMON[@]}" --cp-backup-overlay artifacts/a6700-boot/analysis/caminit-overlay/Backup-caminit-overlay-mapB.bin \
  --cp-backup-overlay-sha256 ccb63c7bca11770f044934ccb52692bdc3df49598b6d62ba2d052933e867144e "${DUMP[@]}"
$P -m unittest tests.test_a6700_cp_backup_overlay tests.test_a6700_cp_rdcl0_groups tests.test_a6700_cp_run -q
shasum -a 256 artifacts/a6700-boot/run/fat/Backup.bin artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin
```

The disassembly was produced with `capstone` (5.0.7, project venv) on `cpapp-b.bin` at the VA
offsets in section 5.

## 9. Limits

- Model result, not device behaviour. The overlay is a provisional input (E9297 section 9); Q1
  decides whether the retail unit has the same value.
- `0x400` at `0x80000000` is one 4-byte probe at 20 s; no write watch exists in the model. The
  store attribution rests on the value and the PC chain [I].
- The stock base was not used for any fix claim; it aborts earlier (section 0).
- Repeat count is 2 per arm (runs 02/04 and 03/05). The klog is timestamp-free (E9280 section 11.5).
- The snapshot carries the E9299 build caveat (section 1).
