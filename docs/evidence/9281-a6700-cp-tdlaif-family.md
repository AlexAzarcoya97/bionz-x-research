# E9281 - ILCE-6700 CP: the counted `cp-tdlaif-ports=N` AIF family, the pair alias for groups 0..2, and the measured stop move from `0xF3A2F804` to `0xF382F008`

Date: 2026-11-30. Simulator only: QEMU `sony-a6700-cp` on the measured `cpapp-b.bin`.
No camera, USB, SD, host `/dev/mem`, service-mode or firmware-write access. Labels:
**[O]** observed (instruction, data word, census, machine source or a recorded guest
measurement); **[I]** inference from [O]; **[A]** assumption or chosen model rule;
**[U]** unknown.

**Result in one paragraph.** [E9277](9277-a6700-cp-tdlaif1-block.md) §5/§6 is
implemented: the one-page boolean `cp-tdlaif-window` is replaced by the counted
`cp-tdlaif-ports=N` (`0..3`) family over the measured order `0xF3A2E000`,
`0xF3A2F000`, `0xF3A58000`, and the [E9278](9278-a6700-cp-aif-alias-coupling.md)
pair-0 alias is generalised to the three AIF/AIC pairs by group index. With
`(--cp-tdlaif-ports 2 --cp-camtdl-ports 1)` the fail-closed stop moves from the
E9278/E9269 stop `write 0xF3A2F804` to exactly the E9277 §7 prediction
**`read 0xF382F008`, value `0x0`, PC `0x00B44894`** (run 240, one `UNMAPPED`
line) [O measured]. The 20 s diagnostic dumps of `0xF3A2E000`, `0xF3A2F000`,
`0xF382E000` and `0xF382F000` give **two byte-identical per-pair views**
(`4238d9ed…` for both pages of pair 0 and of pair 1) with the guest's own
`+0x08 = 0x1111`, `+0x804 = 0x440`, `+0x818 = 1`, `+0x828 = 1` present in both
views of both pairs (run 241c) [O]. The single-view control
`(--cp-tdlaif-ports 2)` still stops at the first AIC word `read 0xF382E008`
val `0x0`, PC `0x00B44894` (run 242) [O]. The alias remains **[I]**, not
hardware-proven.

## 1. Inputs and identities

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (re-verified in every `summary.json`) |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` after this change | `0152a354678db294d1e5cf3597f904eba1fdedab39633006f8efcf45e12d6855` |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` before this change (E9278 state) | `3a3d291e5d320f7481882ac254f6fcc1ee47651c8ae45cfca1b7387009431208` |
| `tools/research/a6700_cp_run.py` after this change | `1325bba660040339a05595cf1fcb705756683d812eba36ac9a5bb2513e9369ee` |
| `tools/research/a6700_cp_run.py` before this change (E9269/E9278 state) | `9aab33a5a0e9709ee1acbaa9770114bd4f216dc5184615e98bb55f103b66690a` |
| `tests/test_a6700_cp_tdlaif_ports.py` (new, 19 tests) | `92af8d39da4738d41e60417ee7f4a2f95c02769f5057cf4a2f53e3439dd79b36` |
| QEMU (this change) | `e0b054f9704bc1c6bc38eabfd5e6ac09f903147548562ce5b16330a38c7d12e0` |
| QEMU snapshot | `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-e0b054f9` |
| QEMU (superseded E9278 runs 230/231) | `76b2c7566e2585263fa02f14921588652ece0428f24db06b03a4a33d028c67b6` |
| Preloads | `Backup-mapB.bin` `dd907143…`, `DmmCfg.bin` `c1d7f0aa…`, `rec-table.bin` `752c3231…`, `bksb.bin` `93309381…`, `loader_spi.bin` `314d372d…`, `MIS.bin` `4cd3e9bc…` |

The AP machine `sony-a6700.c`, `a6700_run.py`, `a6700_link_harness.py`, the
shared documents and the generated map/status files were not edited by this
change. QEMU execution was not serialized against other agents' QEMUs; each run
started immediately, completed inside its timeout and left its own receipt.

## 2. The contract

### 2.1 Machine (`hw/arm/sony-a6700-cp.c`)

| Change | Effect |
| --- | --- |
| `#define CP_TDLAIF_PORTS_PAGES 3`, `CP_TDLAIF_PORTS_PAGE 0x1000` and `static const hwaddr cp_tdlaif_ports_bases[3] = {0xF3A2E000, 0xF3A2F000, 0xF3A58000}` | The measured group order of E9264 §2 and E9277 §2/§6, [O] |
| `bool tdlaif_window` → `uint32_t tdlaif_ports`; `cp_get_tdlaif_ports`/`cp_set_tdlaif_ports` visitor pair; `n > CP_TDLAIF_PORTS_PAGES` refused with `cp-tdlaif-ports must be 0..%d`; `instance_init` default `0` | Same shape as `cp-camtdl-ports` (E9269 §2) |
| `object_class_property_add_bool("cp-tdlaif-window", …)` removed; `object_class_property_add("cp-tdlaif-ports", "uint32", …)` added | The boolean is **not** kept as a second property or alias |
| `for (i < s->tdlaif_ports) aif_mr[i] = cp_create_regs(sysmem, "cp-tdlaif-ports<i>", cp_tdlaif_ports_bases[i], CP_TDLAIF_PORTS_PAGE, false)` | One 4 KiB plain-storage region per increment: reset 0, writes read back, no exception word, no status/clock/interrupt/transfer |
| In the `cp-camtdl-ports` loop: `if (i < CP_TDLAIF_PORTS_PAGES && aif_mr[i]) { cp_alias_regs(sysmem, "cp-camtdl-ports<i>-alias", cp_camtdl_ports_bases[i], aif_mr[i], CP_TDLAIF_PORTS_PAGE); continue; }` | When both counts cover the group, its AIC page is an alias of the pair's one storage; the `continue` skips the independent creation. Groups 3/4 (dual-role pages) have no AIF page and stay plain |

The pair is matched **by group index**, not by page arithmetic: the AIF bases are
`+0x1000` and `+0x29000` apart, but `cp_camtdl_ports_bases[i]` is the same
group's port page for `i = 0..2` [O E9264 §2 table, E9277 §5 table]. `aif_mr[]`
is the only place an AIF storage pointer is kept; `cp_alias_regs` allocates no
words and no ops (E9278 §2 unchanged).

### 2.2 Runner (`tools/research/a6700_cp_run.py`)

* `--cp-tdlaif-ports N` (`int`, default `0`, range `0..3`), refused in
  `build_cmd` with `--cp-tdlaif-ports must be 0..3, not N` and by the CLI.
* Emitted as `,cp-tdlaif-ports=N` **only when `N > 0`**, after
  `cp-camtdl-window` and before `cp-camtdl-ports`; the default command stays
  byte-identical (E9277 §6).
* `summary.json` records `cp_tdlaif_ports` in every run (0 on the default, as
  `cp_camtdl_ports` already does); the superseded `cp_tdlaif_window` key is gone.
* `--cp-tdlaif-window` is no longer accepted.

## 3. The pair rule and the alias table

The rule of E9277 §5, as implemented [A model, I hardware]. `aif_on = i <
cp-tdlaif-ports`, `aic_on = i < cp-camtdl-ports`.

| i | Group | AIF base (AIF view) | AIC base (port view) | Delta | both on | AIF only | AIC only |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 0 | CAMTDL0 | `0xF3A2E000` | `0xF382E000` | `0x200000` | one storage at AIF, alias at AIC | plain `0xF3A2E000` | plain `0xF382E000` |
| 1 | CAMTDL1 | `0xF3A2F000` | `0xF382F000` | `0x200000` | one storage at AIF, alias at AIC | plain `0xF3A2F000` | plain `0xF382F000` |
| 2 | CAMTDL2 | `0xF3A58000` | `0xF3858000` | `0x200000` | one storage at AIF, alias at AIC | plain `0xF3A58000` | plain `0xF3858000` |
| 3 | G3_TDL | — | `0xF40A0000` | — | — | — | plain (dual-role page) |
| 4 | G4_TDLLV | — | `0xF3C80000` | — | — | — | plain (dual-role page) |

Group 2 keeps the same pair relation even though its AIF base is the third
entry of the measured open order rather than a consecutive page: the AIC page of
group 2 is `cp_camtdl_ports_bases[2]` [O E9264 §2, E9277 §5]. The offset
identity (`+0x200` descriptor blocks read by the AIF dump = the port table `sec`
field of the group's AIC ports) is the [I] basis of the coupling (E9272 §2.3);
the alias is a model choice, not a silicon claim [U].

## 4. Build and snapshot

One shell invocation under the shared build lock, as before:

```sh
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
```

Exit 0; `[4/8] Compiling C object … hw_arm_sony-a6700-cp.c.o` with no warning.
Snapshot: `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-e0b054f9`,
SHA-256 `e0b054f9704bc1c6bc38eabfd5e6ac09f903147548562ce5b16330a38c7d12e0`
(33,994,048 B). The binary contains the string `cp-tdlaif-ports` [O].

## 5. Runs

Flag set of every run (E9269 set with the new count):

```
--loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window
--cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window
--cp-zpd-window --cp-camtdl-window --cp-tdlaif-ports 2 [--cp-camtdl-ports N]
--cores 4
```

plus the E9269 backup and the five preloads. `QBIN` named the snapshot above.

| Run | Flags / mode | Exit | First stop | `UNMAPPED` | Notes |
| --- | --- | --- | --- | ---: | --- |
| `cp-run-240-tdlaif-n2` | `--cp-camtdl-ports 1`, fail-closed, `--timeout 40` | **2** (boundary) | **read `0xF382F008` val `0x0`, PC `0x00B44894`** | 1 | E9277 §7 bold row, measured. No AIF/other mapped-page line |
| `cp-run-242-tdlaif-single` | no `--cp-camtdl-ports`, fail-closed, `--timeout 40` | **2** (boundary) | **read `0xF382E008` val `0x0`, PC `0x00B44894`** | 1 | Plain single-view path: AIF pages 0/1 mapped without any AIC page |
| `cp-run-241-tdlaif-n2-diag` | `--cp-camtdl-ports 1`, `--mmio-stop off`, `--dump-klog --dump-after 20`, `--timeout 45`, four dumps | 0 (harness quit) | first stop `read 0xF382F008` (recorded, run continues) | 64 | Pair 0 identical; pair 1's AIC page is **not mapped** (`aic1-view.bin` all zero), AIF1 plain with its three own words |
| `cp-run-241b-tdlaif-n2-diag-camtdl2` | `--cp-camtdl-ports 2`, `--mmio-stop off`, dumps, HMP sampling on | stalled (killed) | `write 0xF3A58804` val `0x440`, PC `0x0054017C` | 64 | Verdict `stalled` before `--dump-after 20`: **no dumps written**; kept as a receipt, not reused |
| `cp-run-241c-tdlaif-n2-diag-camtdl2` | same as 241b plus `--no-hmp-sample` | 0 (harness quit) | `write 0xF3A58804` val `0x440`, PC `0x0054017C` | 64 | 20 s dumps of both views of pairs 0 and 1; **both pairs byte-identical** |

Run 240's single fail-closed line [O, verbatim]:

```
a6700-cp: UNMAPPED read addr=0xf382f008 size=4 val=0x0 pc=0x00b44894
```

`grep -ac UNMAPPED cp-run-240/stderr.log` = 1; there is no
`addr=0x(f3a2e|f3a2f|f3a58|f382e|f3858)` line in it. `summary.json` records
`cp_tdlaif_ports = 2`, `cp_camtdl_ports = 1`, and the option substring
`,cp-camtdl-window=on,cp-tdlaif-ports=2,cp-camtdl-ports=1` [O].

Run 242's line [O, verbatim]:

```
a6700-cp: UNMAPPED read addr=0xf382e008 size=4 val=0x0 pc=0x00b44894
```

This is the group-0 port registration of the same open, unmapped because no
`cp-camtdl-ports` page is declared: the "only the AIF count covers the pair"
case creates the plain AIF page and no AIC page, so the stop is the first AIC
word. The task's alternate expectation ("still `0xF382F008`") does not hold
without an AIC page; the measured stop is recorded exactly.

### 5.1 Receipts

| File | SHA-256 |
| --- | --- |
| `cp-run-240-tdlaif-n2/stderr.log` | `a7169226c07d29f418fc6d0b8cd6bd582ec93f1ba6b42b12dddb7f5ce3714968` |
| `cp-run-240-tdlaif-n2/summary.json` | `d4a86ee340c10a3168201c6a79f001738846fb93fb2f20453dc0529ce25a353c` |
| `cp-run-242-tdlaif-single/stderr.log` | `8e22fc89de3cf79b50b8c6c623acf267d4ede9e9a4a68ea20b5b24a5b44ec49a` |
| `cp-run-242-tdlaif-single/summary.json` | `3e6d5928fd6f2f8104bdb84d7edddd47a78c9e5a8f62aab38830be6f6c3bcb0f` |
| `cp-run-241-tdlaif-n2-diag/stderr.log` | `abf2f7fe92c5d797de31c38bece7ec489ae5c699546afe9a687747f2ac097311` |
| `cp-run-241-tdlaif-n2-diag/summary.json` | `1661b039a85400c6f15c5f9a1afb10c695f49961d92a842160d2ec99407bb4e8` |
| `cp-run-241b-…-camtdl2/stderr.log` | `bb513ef51c669efabd06a6375e28ae9c0f222fbf577cdcc511f0ede5e0bdc1e0` |
| `cp-run-241b-…-camtdl2/summary.json` | `aa2b5eb3b54d3976317b7b751fd13c966a4882c84e6b73498df446d26a643c55` |
| `cp-run-241c-…-camtdl2/stderr.log` | `ccf316e3b6f3cb87f2b025b426e209eb10af11fb801e43087da4f0f7b2b6bf78` |
| `cp-run-241c-…-camtdl2/summary.json` | `06425b9fea8b4d0e8d8eaba1dc304ff27e952dd5da8a11b6863655907cc97e4a` |

All five `summary.json` files name `qemu_sha256
e0b054f9704bc1c6bc38eabfd5e6ac09f903147548562ce5b16330a38c7d12e0` and `image_sha256
61b7fe5c…` [O].

## 6. Dump evidence

`cp-run-241c` (`--cp-tdlaif-ports 2 --cp-camtdl-ports 2`, four 4 KiB HMP
`pmemsave` windows at 20 s):

| Dump | Address | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `aif0-view.bin` | `0xF3A2E000` | 4096 | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aic0-view.bin` | `0xF382E000` | 4096 | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aif1-view.bin` | `0xF3A2F000` | 4096 | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aic1-view.bin` | `0xF382F000` | 4096 | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |

`cmp` reports each pair identical (and all four pages identical, because both
groups receive the same four open words and the same four-field port
registration) [O]. Non-zero words, every other word 0 [O]:

| Offset | Pair 0 value | Pair 1 value | Writer |
| --- | --- | --- | --- |
| `+0x008` | `0x00001111` | `0x00001111` | AIC 4-bit field RMW of `base+0x08`, PC `0x00B44894`/`0x00B4489C`/`0x00B448A2` |
| `+0x804` | `0x00000440` | `0x00000440` | AIF open, PC `0x0054017C` |
| `+0x818` | `0x00000001` | `0x00000001` | AIF open, PC `0x005401C0` |
| `+0x828` | `0x00000001` | `0x00000001` | AIF open, PC `0x005401C4` |
| `+0x808` | 0 (RMW of 0) | 0 (RMW of 0) | AIF open, PC `0x0054019E` |

Direction, per word [O]:

* **AIC view to AIF view.** `+0x008 = 0x1111` is composed by the port
  registration (four 4-bit fields) and appears in the AIF dump of the same
  group. With independent storages the AIF dump would read 0 there.
* **AIF view to AIC view.** `+0x804`, `+0x818`, `+0x828` are AIF-page writes
  and appear in the port-page dump of the same group. The dumps are reads of
  the two apertures, so each view sees the other's writes.

Pair 1 is the new evidence (E9278 measured pair 0 only). Its hash equals pair
0's hash for the content reason above, not because the two pairs share storage:
a write to `0xF3A2F000` cannot be visible at `0xF3A2E000`, which the run does
not attempt and the model does not express (one storage per pair).

`cp-run-241` (`--cp-camtdl-ports 1`) is the complementary case: pair 0 is
identical (`4238d9ed…` twice), while `aic1-view.bin` is the all-zero page
(`ad7facb2586fc6e966c004d7d1d16b024f5805ff7cb47c7a85dabd8b48892ca7`) because
`0xF382F000` is not covered by the port count and stays unmapped (its read at
`0x00B44894` is the recorded first `UNMAPPED` line). `aif1-view.bin`
(`768414cd5224c8713115b168aa56b3cfca499851fb3245a6dec0219db3361311`) holds only
`+0x804 = 0x440`, `+0x818 = 1`, `+0x828 = 1` - the plain single-view page, as
the rule requires [O].

### 6.1 First-unmapped order in `cp-run-241c`

`grep -a UNMAPPED … | sed -n '1,16p'` [O]:

```
write 0xf3a58804 val=0x440 pc=0x0054017c
read  0xf3a58808 val=0x0   pc=0x0054019e
write 0xf3a58818 val=0x1   pc=0x005401c0
write 0xf3a58828 val=0x1   pc=0x005401c4
read  0xf3858008 val=0x0   pc=0x00b44894
write 0xf40a0804 val=0x660 pc=0x0054017c
…
write 0xf3c80804 val=0x19e pc=0x0054017c
…
write 0xf3410158 val=0x1   pc=0x0076ca86
```

No `0xf3a2e`, `0xf3a2f`, `0xf382e` or `0xf382f` line exists: those four pages
are mapped and answer. This is E9269 §4's order with the two coupled pairs
removed, and it confirms E9277 §7's rows `(2,2) write 0xF3A58804 = 0x440` and
`(3,2) read 0xF3858008 = 0` [O measured here].

### 6.2 Boottime unchanged

`boottime.strings.txt` of `cp-run-241` and `cp-run-241c` has 96 strings and is
identical to `cp-run-192`'s: `diff <(sort …) <(sort …)` empty, sorted SHA-256
`1a9d993852aced4a382168549c7649586b9fc41575c23dc43be5c293fbf69515`, the same
value E9269 §4 recorded [O]. No guest decision consumes a word read from the
mapped pages (E9264 §4.6, E9277 §3.4) [I from the census, measured here].

## 7. Tests

New module `tests/test_a6700_cp_tdlaif_ports.py` (19 tests, all OK):

* Default command byte-identical; `,cp-tdlaif-ports=N` for every `N` in `1..3`,
  in the position after `cp-camtdl-window` and before `cp-camtdl-ports` /
  `cp-dmac-model`; no `cp-tdlaif-window` anywhere.
* Range: `-1`, `4`, `9` refused by `build_cmd`; `4`/`9` refused through the CLI;
  `--cp-tdlaif-window` is rejected by the CLI.
* Summary: `cp_tdlaif_ports = 2` with the matching option, `0` without, and no
  `cp_tdlaif_window` key.
* Source: exact three-page order; `uint32` property with the `0..3` guard and
  default `0`; single creation site through the array; no create call names an
  AIF literal; the boolean and its defines are gone from machine and runner.
* Pair rule: the two arrays pair by index with delta `0x200000` (including
  group 2's non-consecutive base); one `aif_mr[i] =` assignment; one
  `cp_alias_regs` call site; three `memory_region_init_alias` constructors
  (the new one plus the pre-existing `cp.pcie-ep-alias`/`cp.dram-alias`); the
  alias guard needs both counts; `continue` precedes the independent creation;
  no `i == 0` special case; the alias follows its storage; comments label the
  alias [I] (E9272 §2.3, E9277 §5).

Focused run: `$HOME/qemu-a6700-build/venv/bin/python -m unittest
tests.test_a6700_cp_tdlaif_ports tests.test_a6700_cp_run -q` → **69 tests, OK**
(54 s). The `usage:` text in the output is the expected stderr of
`test_a6700_cp_run`'s negative `--mmio-stop maybe` case.

**Superseded assertions (owner-side, not edited here).** Three earlier modules
pin the removed boolean and the "sibling AIF pages unmapped" premise. Per this
change's file ownership they were run but not edited; the failures are exactly
the superseded pins, not regressions:

| Module | Result | Failing/erroring items and minimal owner-side fix |
| --- | --- | --- |
| `tests/test_a6700_cp_alias.py` | 2 failures, 4 errors | Option tests pass `tdlaif_window=`/expect `cp-tdlaif-window=on`; source pins expect `tdlaif_mr`, `cp-camtdl-ports0-alias`, `CP_TDLAIF_PAGE`, `if (i == 0 && tdlaif_mr)`. Replace with `tdlaif_ports=`/`cp-tdlaif-ports=` and the index guard; the alias tests are rewritten in the new module |
| `tests/test_a6700_cp_tdlaif.py` | 3 failures, 4 errors | Boolean flag/summary tests; `CP_TDLAIF_BASE`/`cp-tdlaif-window` pins; `assertNotIn("0xF3A2F", bare)` and the single-`0xF3A2xxxx` literal pin. The module is superseded by `test_a6700_cp_tdlaif_ports.py` |
| `tests/test_a6700_cp_camtdl0_port.py` | 2 failures, 2 errors | `tdlaif_window=` kwarg and `cp_tdlaif_window` summary key; `assertNotIn("0xF3A2F", bare)`, `aifs == [0xF3A2E000]`; the comment citation `0xF3A2F804` was dropped with the old paragraph and can be restored by its owner |
| `tools/research/a6700_link_harness.py` (not in this change's file set) | not run | `CP_OPTION_FLAGS` still passes `--cp-tdlaif-window` and `_cp_qemu_command` passes `tdlaif_window=True`; it needs `"--cp-tdlaif-ports", "1"` in place of the flag (or `tdlaif_ports=1`). Its own tests were not run here |

The full suite (`unittest discover -s tests`) was not run (task scope).

**Test pin updates (2026-11-30).** The owner-side edits of the three superseded
modules above were made in the test files only; the machine, the runner and the
shared documents were not touched. Each changed pin cites this record.

* `tests/test_a6700_cp_alias.py`: 2 failures and 4 errors before, 0 after.
  Reason: the boolean `tdlaif_window` kwarg, the `i == 0 && tdlaif_mr` guard,
  the `cp-camtdl-ports0-alias` name and the `CP_TDLAIF_PAGE` define were replaced
  by the counted `tdlaif_ports` kwarg, the `i < CP_TDLAIF_PORTS_PAGES && aif_mr[i]`
  guard, the `cp-camtdl-ports<i>-alias` name and `CP_TDLAIF_PORTS_PAGE`.
* `tests/test_a6700_cp_tdlaif.py`: 3 failures and 4 errors before, 0 after.
  Reason: `CP_TDLAIF_BASE`/`cp-tdlaif-window` are gone; the array pins check the
  three-entry counted order and the `cp_tdlaif_ports` summary key. The
  "sibling AIF pages are absent" pin is retargeted to "no literal create call
  names them", because the count loop now creates them.
* `tests/test_a6700_cp_camtdl0_port.py`: 2 failures and 2 errors before, 0 after.
  Reason: the `tdlaif_window` kwarg and `cp_tdlaif_window` key are gone; the
  `0xF3A2F` absence and `aifs == [0xF3A2E000]` pins are retargeted to the two
  `0xF3A2` array entries; the `0xF3A2F804` citation was dropped from the machine
  comments and is retargeted to the live census citation `0xF3A2E804`.
* Result: `$HOME/qemu-a6700-build/venv/bin/python -m unittest
  tests.test_a6700_cp_alias tests.test_a6700_cp_tdlaif
  tests.test_a6700_cp_camtdl0_port tests.test_a6700_cp_tdlaif_ports -q` →
  `Ran 51 tests`, `OK`, exit 0.
* Still open: `tools/research/a6700_link_harness.py` (`CP_OPTION_FLAGS` and
  `tdlaif_window=True`) is outside this pass and its tests were not run.

## 8. Limits

* **The alias is [I].** One storage per pair is the model choice of E9272 §2.3
  and E9277 §5; the image proves the shared offsets and the descriptor identity,
  not the silicon decode. Nothing here is a hardware claim [U].
* **No status, producer, transfer, clock or interrupt.** `+0x08` stays the
  guest's own composed word, the `+0x200 + 0x80p` descriptor blocks stay 0 until
  the guest writes the AIC `sec` words, and `+0x800/+0x804/+0x830..+0x874` are
  programming words only.
* **Diagnostics are state at 20 s**, not a boot completion. `--mmio-stop off`
  answers unmapped reads 0 and drops unmapped writes, so later guest state is
  not evidence of the mapped pages.
* **The 64-entry list is capped**: absence of an address past the cap is not
  proof of absence; presence of the mapped pairs' lines is structural.
* **`cp-run-241b` has no dumps.** Its verdict `stalled` ended the run before
  `--dump-after 20`. It is kept because it is a real receipt of the `(2,2)`
  configuration; its first-unmapped line agrees with 241c.
* **Group 2 alias is modelled, not measured**: no run declared
  `cp-tdlaif-ports 3`.

## 9. Next boundary

1. **`(3,2)` measured already in the diag** (`read 0xF3858008` val 0, PC
   `0x00B44894`), and `(2,2)`'s first stop is `write 0xF3A58804 = 0x440`
   (PC `0x0054017C`). The next fail-closed step is `cp-tdlaif-ports 3
   --cp-camtdl-ports 2`, predicted stop `read 0xF3858008` [A from the measured
   order], then `cp-tdlaif-ports 3 --cp-camtdl-ports 3` (predicted
   `write 0xF40A0804 = 0x660`), then the dual-role pages via
   `cp-camtdl-ports 4..5` (E9269 already measured their end states).
2. **Group-2 alias measurement** (dumps of `0xF3A58000`/`0xF3858000`) for the
   same byte-identity check pair 2 now models.
3. **Not for this change**: the `TdlAif` start/stop/set-func family methods
   (unreached, gated by `client+9`), the mode-word meaning, and the hardware
   alias [U].

## 10. Receipts and commands

```sh
# image
shasum -a 256 artifacts/a6700-boot/cp-fw/cpapp-b.bin
# 61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559

# build + snapshot
LOCK=$HOME/qemu-a6700-build/.build-lock
while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
cp "$HOME/qemu-a6700-build/qemu-10.0.0/build/qemu-system-aarch64" \
   artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-e0b054f9
# e0b054f9704bc1c6bc38eabfd5e6ac09f903147548562ce5b16330a38c7d12e0

# common flags
COMMON=(--loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window
        --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window
        --cp-zpd-window --cp-camtdl-window
        --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin
        --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin
        --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin
        --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin
        --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin
        --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin)
export QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-e0b054f9
P=$HOME/qemu-a6700-build/venv/bin/python

# 240: fail-closed (2,1)
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-240-tdlaif-n2 \
  "${COMMON[@]}" --cp-tdlaif-ports 2 --cp-camtdl-ports 1 \
  --cores 4 --timeout 40 --no-hmp-sample
# 2; verdict exited; stop read addr=0xf382f008 size=4 pc=0x00b44894

# 242: fail-closed single view (2,0)
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-242-tdlaif-single \
  "${COMMON[@]}" --cp-tdlaif-ports 2 --cores 4 --timeout 40 --no-hmp-sample
# 2; verdict exited; stop read addr=0xf382e008 size=4 pc=0x00b44894

# 241: diag (2,1)
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-241-tdlaif-n2-diag \
  "${COMMON[@]}" --cp-tdlaif-ports 2 --cp-camtdl-ports 1 \
  --cores 4 --timeout 45 --mmio-stop off --dump-klog --dump-after 20 \
  --dump-mem 0xF3A2E000:0x1000:aif0-view \
  --dump-mem 0xF3A2F000:0x1000:aif1-view \
  --dump-mem 0xF382E000:0x1000:aic0-view \
  --dump-mem 0xF382F000:0x1000:aic1-view
# 0; verdict exited; stop read addr=0xf382f008 size=4 pc=0x00b44894

# 241b: diag (2,2), HMP sampling on -> stalled before the dump
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-241b-tdlaif-n2-diag-camtdl2 \
  "${COMMON[@]}" --cp-tdlaif-ports 2 --cp-camtdl-ports 2 \
  --cores 4 --timeout 45 --mmio-stop off --dump-klog --dump-after 20 \
  --dump-mem … (same four)
# stalled (killed); verdict stalled; stop write addr=0xf3a58804 size=4 pc=0x0054017c

# 241c: diag (2,2) with --no-hmp-sample -> 20 s dumps
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-241c-tdlaif-n2-diag-camtdl2 \
  "${COMMON[@]}" --cp-tdlaif-ports 2 --cp-camtdl-ports 2 \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off --dump-klog --dump-after 20 \
  --dump-mem 0xF3A2E000:0x1000:aif0-view \
  --dump-mem 0xF3A2F000:0x1000:aif1-view \
  --dump-mem 0xF382E000:0x1000:aic0-view \
  --dump-mem 0xF382F000:0x1000:aic1-view
# 0; verdict exited; stop write addr=0xf3a58804 size=4 pc=0x0054017c

# checks
cmp artifacts/a6700-boot/cp-run-241c-tdlaif-n2-diag-camtdl2/aif0-view.bin \
    artifacts/a6700-boot/cp-run-241c-tdlaif-n2-diag-camtdl2/aic0-view.bin   # identical
cmp artifacts/a6700-boot/cp-run-241c-tdlaif-n2-diag-camtdl2/aif1-view.bin \
    artifacts/a6700-boot/cp-run-241c-tdlaif-n2-diag-camtdl2/aic1-view.bin   # identical
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-240-tdlaif-n2/stderr.log    # 1
grep -aEc 'addr=0x(f3a2e|f3a2f|f3a58|f382e|f3858)' \
  artifacts/a6700-boot/cp-run-240-tdlaif-n2/stderr.log                    # 0
diff <(sort artifacts/a6700-boot/cp-run-241c-tdlaif-n2-diag-camtdl2/boottime.strings.txt) \
     <(sort artifacts/a6700-boot/cp-run-192-zpd-diag/boottime.strings.txt) # empty

# focused tests
$P -m unittest tests.test_a6700_cp_tdlaif_ports tests.test_a6700_cp_run -q    # OK

# source identity
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700-cp.c \
  tools/research/a6700_cp_run.py tests/test_a6700_cp_tdlaif_ports.py
# 0152a354678db294d1e5cf3597f904eba1fdedab39633006f8efcf45e12d6855
# 1325bba660040339a05595cf1fcb705756683d812eba36ac9a5bb2513e9369ee
# 92af8d39da4738d41e60417ee7f4a2f95c02769f5057cf4a2f53e3439dd79b36
```

Registration of this record in `docs/map/sources/qemu-a6700.toml`, the map
build, the status page and `docs/a6700-cp/README.md` are owner-side shared-file
jobs outside this change's file set.

## 11. Open questions

1. **Hardware alias of pairs 0..2** [U]: remains a model rule; no read of both
   apertures of one word on hardware exists.
2. **Pair 2** (`0xF3A58000`/`0xF3858000`) alias is modelled but unmeasured (no
   `cp-tdlaif-ports 3` run).
3. **Group 1/2 descriptor blocks** are zero until the guest writes them; the
   producer is [U] as for group 0.
4. **Why `cp-run-241b` stalled** under HMP sampling while 241c ran to 20 s is
   [U]; the two runs differ only in `--no-hmp-sample`, and the first-unmapped
   line is identical. It is not a fidelity claim about the guest.
5. **Superseded test modules and the link harness** listed in §7 need their
   owner-side edits before a full-suite run is green.

## 12. Max-window frontier (`--cp-tdlaif-ports 3 --cp-camtdl-ports 5`)

Simulator only. Same QEMU snapshot (`qemu-system-aarch64-e0b054f9`, SHA-256
`e0b054f9704bc1c6bc38eabfd5e6ac09f903147548562ce5b16330a38c7d12e0`) and image
`cpapp-b.bin` (`61b7fe5c…`). No code, runner or test change; no new window was
mapped. The run used only the input counts the E9281 family already supports.

**Command.** The E9281 §5 flag set, with `--cp-tdlaif-ports 3 --cp-camtdl-ports 5`
in place of `2`/`1`, plus the run-specific options below. `QBIN` named the
snapshot. Runs were started in parallel.

```sh
# 250: fail-closed
python -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-250-maxwindows \
  "${COMMON[@]}" --cp-tdlaif-ports 3 --cp-camtdl-ports 5 \
  --cores 4 --timeout 40 --no-hmp-sample
# exit 2; verdict exited; stop write addr=0xf3410158 size=4 pc=0x0076ca86

# 251: diagnostic, 20 s, eight dumps
python -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-251-maxwindows-diag \
  "${COMMON[@]}" --cp-tdlaif-ports 3 --cp-camtdl-ports 5 \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off \
  --dump-klog --dump-after 20 \
  --dump-mem 0xF382E000:0x1000:aic0-view --dump-mem 0xF382F000:0x1000:aic1-view \
  --dump-mem 0xF3858000:0x1000:aic2-view --dump-mem 0xF40A0000:0x1000:aic3-view \
  --dump-mem 0xF3C80000:0x1000:aic4-view \
  --dump-mem 0xF3A2E000:0x1000:aif0-view --dump-mem 0xF3A2F000:0x1000:aif1-view \
  --dump-mem 0xF3A58000:0x1000:aif2-view
# exit 0; verdict exited; stop write addr=0xf3410158 size=4 pc=0x0076ca86
```

`summary.json` of both runs records `cp_tdlaif_ports = 3`, `cp_camtdl_ports = 5`
and the option substring `cp-tdlaif-ports=3,cp-camtdl-ports=5` [O].

**Measured stop [O].** Run 250 has one `UNMAPPED` line:

```
a6700-cp: UNMAPPED write addr=0xf3410158 size=4 val=0x1 pc=0x0076ca86
```

This is the E9281 §6.1 prediction for the last entry of the order. Per the
E9281 §6.1 census, `0xF40A0804`, `0xF3C80804` and the five port and three AIF
pages are now mapped, so none of them is the stop address.

**First-unmapped head after the max windows [O]** (run 251, the first lines of
the 64-entry list):

```
write 0xf3410158 val=0x1       pc=0x0076ca86
read  0xf34100a0 val=0x0       pc=0x0076c33c
write 0xf34100a8 val=0x0       pc=0x0076c34e
read  0xf34100ac val=0x0       pc=0x0076c352
write 0xf34100b0 val=0x40      pc=0x0076c2d0
write 0xf3412004 val=0x0       pc=0x0076cfba
write 0xf3412000 val=0x0       pc=0x0076cfc0
write 0xf3410104 val=0x80000000 pc=0x0076cfc6
```

`grep -aEc 'addr=0x(f382e|f382f|f3858|f40a0|f3c80|f3a2e|f3a2f|f3a58)' stderr.log`
= 0 in run 251. The list is capped at 64 entries, so absence past the cap is not
proof of absence.

**Page identity (run 251, `--cp-tdlaif-ports 3 --cp-camtdl-ports 5`) [O].**

| Dump | Address | SHA-256 | Non-zero words |
| --- | --- | --- | --- |
| `aic0-view.bin` | `0xF382E000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` | `+0x08 = 0x1111`, `+0x804 = 0x440`, `+0x818 = 1`, `+0x828 = 1` |
| `aif0-view.bin` | `0xF3A2E000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` | same as `aic0` |
| `aic1-view.bin` | `0xF382F000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` | same as `aic0` |
| `aif1-view.bin` | `0xF3A2F000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` | same as `aic0` |
| `aic2-view.bin` | `0xF3858000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` | same as `aic0` |
| `aif2-view.bin` | `0xF3A58000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` | same as `aic0` |
| `aic3-view.bin` (G3_TDL, `0xF40A0000`) | `0xF40A0000` | `dc1e45cbd873ae4f15c3ae9c61338da095fd335b8e2883f47dd845c2db20d95a` | `+0x08 = 0x111111`, `+0x804 = 0x660`, `+0x818 = 1`, `+0x828 = 1` |
| `aic4-view.bin` (G4_TDLLV, `0xF3C80000`) | `0xF3C80000` | `3194edb34713741b44dead25386f8276e667fd628cec270219ceb29df598b49e` | `+0x08 = 0x1101`, `+0x804 = 0x19E`, `+0x818 = 1`, `+0x828 = 1` |

The three AIC/AIF pairs are byte-identical to one another, as E9281 §6 measured
for pairs 0 and 1 (`4238d9ed…`). Pair 2 (`0xF3858000`/`0xF3A58000`) is measured
here for the first time and matches the same content. The two dual-role pages
(groups 3/4) are plain storage with their own words; they are not part of any
pair and the `0x660`/`0x19E` values are the E9281 §6.1 writes at
`0xF40A0804`/`0xF3C80804` [O].

**Boottime check [O, not identical].** `boottime.strings.txt` of run 251 has 96
strings. Sorted, its SHA-256 is `2c05fecf733897f61817f32e00936598c5d402362e09b9f661441f01369a0c22`,
**not** E9281's `1a9d9938…`. Exactly one line differs, and only in its core
tag: `2: pcieif_blog_ready` (runs 192, 241, 241c) becomes `3: pcieif_blog_ready`
(run 251). The other 95 lines are identical. The run ends in the same
sequence as runs 192 and 241c: `Snapshot Debug Image Saved`, `Entering Exception
Monitor`, then `Exception detected from other core` on cores 0, 1 and 3 in a
different order. `tsk_init end` is present in run 251 at the same line
(`0:  2AC E  tsk_init end`), as in run 241c [O]. The core tag of the
`pcieif_blog_ready` line is an ordering effect of the concurrent cores, not a
new guest message [I]. Because the sorted SHA is not identical, E9281's
"boottime unchanged" claim does not extend to this run without this qualifier.

**Receipts [O].**

| File | SHA-256 |
| --- | --- |
| `cp-run-250-maxwindows/stderr.log` | `b03580ee4fb4a017b905b0d9664d4cea60aae5494cf5783e91a4ebca9049db9c` |
| `cp-run-250-maxwindows/summary.json` | `5b05463306874232ab8714b8b78a9d4442cfc5841be1ad4cfc058109d7037481` |
| `cp-run-251-maxwindows-diag/stderr.log` | `b140ffab985c2c04bb26e78f116f0c98158fa33f78ebb3e2071434e80f8d2f1e` |
| `cp-run-251-maxwindows-diag/summary.json` | `8961baab29ec7c9ab89714cb406b5146eeb76529c932551d3bfdc15f87102554` |

**Labels.** [O] the stop, the head list, the dump hashes and the non-zero words
of the dumps. [I] the pair identity and the "ordering effect" reading of the core
tag. [A] the alias model of E9272/E9277 §5 for groups 0..2, unchanged. [U]
whether the three measured pairs behave as one storage on hardware.

**Frontier.** The max-window frontier is `write 0xF3410158 = 0x1` at PC
`0x0076CA86` [O]. No new window was mapped, and no evidence was taken for the
block at `0xF3410158`. The next block needs its own census (the read/write
pattern, the PC range `0x0076C2D0..0x0076CFC6` and the surrounding
`0xF3410000..0xF3412004` words) before any page is mapped [A]. With the max
windows the fail-closed run stops at this block [O]. The diagnostic run, with
`--mmio-stop off`, continues to its 20 s dump and quits with exit 0, and its
UNMAPPED list continues past this block [O]. Nothing here shows that the CP
reached link init, and this section does not claim it did [O].

## 12. Pair 2 measurement (`cp-tdlaif-ports 3`)

Added after §11 by a follow-up run; no new evidence number. Same binary
(`e0b054f9…`), same image (`61b7fe5c…`), same preloads and flag set as §5 with
`--cp-tdlaif-ports 3 --cp-camtdl-ports 3`.

Commands (`COMMON` as §10, `QBIN` the snapshot above):

```sh
# 243: diag (3,3), 20 s dumps of all six pages
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-243-tdlaif-n3-diag \
  "${COMMON[@]}" --cp-tdlaif-ports 3 --cp-camtdl-ports 3 \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off --dump-klog --dump-after 20 \
  --dump-mem 0xF3A2E000:0x1000:aif0-view --dump-mem 0xF3A2F000:0x1000:aif1-view \
  --dump-mem 0xF3A58000:0x1000:aif2-view --dump-mem 0xF382E000:0x1000:aic0-view \
  --dump-mem 0xF382F000:0x1000:aic1-view --dump-mem 0xF3858000:0x1000:aic2-view
# exit 0; verdict exited; stop write addr=0xf40a0804 size=4 pc=0x0054017c

# 244: fail-closed control (3,3)
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-244-tdlaif-n3 \
  "${COMMON[@]}" --cp-tdlaif-ports 3 --cp-camtdl-ports 3 \
  --cores 4 --timeout 40 --no-hmp-sample
# exit 2 (boundary); verdict exited; stop write addr=0xf40a0804 size=4 pc=0x0054017c
```

**Page hashes, run 243 (20 s, [O]).** Every page is `4238d9ed…`, the same
value as the pair-0 and pair-1 views of §6:

| Dump | Address | SHA-256 |
| --- | --- | --- |
| `aif0-view.bin` | `0xF3A2E000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aic0-view.bin` | `0xF382E000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aif1-view.bin` | `0xF3A2F000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aic1-view.bin` | `0xF382F000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aif2-view.bin` | `0xF3A58000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `aic2-view.bin` | `0xF3858000` | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |

`cmp` reports pair 0, pair 1 and pair 2 each identical [O]. Non-zero words are
the same four in all six pages, every other word 0 [O]: `+0x008 = 0x1111`,
`+0x804 = 0x440`, `+0x818 = 0x1`, `+0x828 = 0x1`. Pair 2's writes (`+0x804`,
`+0x818`, `+0x828`) appear in the AIC page, and its `+0x008` composition
appears in the AIF page. This matches the pattern of §6 for pairs 0 and 1 [O].

**Unmapped list, run 243.** No line names `0xF3A2E`, `0xF3A2F`, `0xF3A58`,
`0xF382E`, `0xF382F` or `0xF3858` (count 0), and no `0xF3858008` line exists.
The list's head is the predicted group-3 row [O]:

```
write 0xf40a0804 val=0x660 pc=0x0054017c
read  0xf40a0808 val=0x0   pc=0x0054019e
write 0xf40a0818 val=0x1   pc=0x005401c0
write 0xf40a0828 val=0x1   pc=0x005401c4
read  0xf40a0008 val=0x0   pc=0x00b44894
write 0xf3c80804 val=0x19e pc=0x0054017c
```

The 64-entry cap applies, as in §8. `UNMAPPED` count = 64.

**Fail-closed stop, run 244 [O].** Single stop, verbatim (`grep -ac UNMAPPED` = 1):

```
a6700-cp: UNMAPPED write addr=0xf40a0804 size=4 val=0x660 pc=0x0054017c
```

The brief expected `read 0xF3858008`. That is the first AIC word of group 2
in the §6.1 order (N=2). With N=3 the group-2 AIC page is mapped, so the first
unmapped access is group 3's first port write. This stop is the predicted row
`(3,3) write 0xF40A0804 = 0x660` of §9.1 [A from the measured order, now O].
The list was not adjusted.

**Boottime, run 243 [O].** `boottime.strings.txt` has 96 strings. The sorted
diff against `cp-run-192-zpd-diag` is empty, and the sorted SHA-256 is
`1a9d993852aced4a382168549c7649586b9fc41575c23dc43be5c293fbf69515`, the same as
§6.2. Run 244 has no `--dump-after`, so it has no boottime file to compare.

**Receipts.**

| File | SHA-256 |
| --- | --- |
| `cp-run-243-tdlaif-n3-diag/stderr.log` | `c8ae0b5248aadb8b319960669a4e66b71c1457d80d1b104f43cbc44b785966ae` |
| `cp-run-243-tdlaif-n3-diag/summary.json` | `81585969a50a1c4669cc14b03207d8d88bcadb600c53254d098e7367a0de89b8` |
| `cp-run-244-tdlaif-n3/stderr.log` | `7d5e0b70ae9e7e01266347b4111a4e1e0e05f250bfd1b9e880efc5a6201803e7` |
| `cp-run-244-tdlaif-n3/summary.json` | `dbc92b2ca43c74ae2933f4922ddf6df8c87bd16c7dcb05908ac1d29fb46c2951` |

Both `summary.json` files name `qemu_sha256
e0b054f9704bc1c6bc38eabfd5e6ac09f903147548562ce5b16330a38c7d12e0` and record
`cp_tdlaif_ports = 3`, `cp_camtdl_ports = 3`.

**Labels.**

* **[O] simulator alias:** in the QEMU model, pair 2's AIF and AIC apertures
  read the same storage. The 20 s dumps show identical views and writes from
  both sides. This is a property of the model (§3 rule, applied to group index
  2), not a hardware measurement.
* **[I] hardware:** nothing here establishes that the silicon aliases pair 2. The
  claim stays [U], as in §8.
* **[A]:** the pair-2 coupling is the chosen model rule of E9272 §2.3 and E9277 §5.
  This run measured its effect in the model only.

**Not claimed.** A hardware alias of pairs 0..2 (open question 1 of §11). Group 3/4
dual-role pages (their AIF page does not exist) and descriptor-block producers
(open question 3) are unchanged.

**Next boundary.** The `(3,3)` stop is `write 0xF40A0804 = 0x660` (§9.1). The
dual-role pages are reached by `--cp-camtdl-ports 4..5` (§9.1, E9269 §4).
