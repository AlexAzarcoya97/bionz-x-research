# E9263 - ILCE-6700 CP: the measured `cp-camtdl-window` contract, the one CamTdl page `0xF3400000`, and the `0xF3A2E804` successor

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or
host `/dev/mem` access. Implements the proposal of
[E9262](9262-a6700-cp-f340-block.md) §7 (the eight-word census behind the stop
[E9261](9261-a6700-cp-zpd-window.md) reached at `0xF34000A0`, write 2, PC
`0x0076DC24`). Labels: **[O]** observed in bytes, disassembly, machine source or a
recorded guest measurement; **[I]** inference; **[A]** assumption (a chosen value, not
derived); **[U]** unknown.

**Result.** An opt-in boolean machine property `cp-camtdl-window` (default off) maps
**exactly the one measured 4 KiB page `0xF3400000`** of the
`Camera::CamCore::CamTdl` control block as plain storage: word-addressable, reset 0,
writes read back, **no exception word**, no side effects, no status/clock/interrupt.
With the E9228/E9245/E9257/E9258/E9261 flag set plus the new window, the fail-closed
stop leaves the page and becomes the write of **`0x440` to `0xF3A2E804` at PC
`0x0054017C`** - exactly the successor E9262 §8 predicted [O measured]. The control
without the flag still stops at the write of `0x2` to `0xF34000A0` at PC
`0x0076DC24` [O]. The 20 s diagnostic's page dump of `0xF3400000:0x1000` holds exactly
the eight census words (`+0x00 = 8`, `+0x08 = 8`, `+0xA0 = 2`, `+0xA4 = 3`,
`+0xA8 = 2`, `+0xAC = 2`, `+0xB0 = 3`, `+0xB4 = 2`) and zero everywhere else, and all
96 `boottime` strings are byte-identical to E9261's `cp-run-192` [O].

## 1. Inputs and identities

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (re-verified) |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/tomco.txt` (default) | SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `cp-fw/loader_spi.bin` / `MIS.bin` | `314d372d…` / `4cd3e9bc…` (E9223 §1) |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c3231…` / `93309381…` (E9223 §1) |
| QEMU (this change) | `f7f1e1135d8263013fbe2b38750eccaa0f7f848fd6ff499856587f5e608e6067` |
| QEMU (E9261 final, without this change) | `da63b1926208076d9128e32dcd36013bb5803e5c26e202d664bdfb1c421c6da4` |
| `hw/arm/sony-a6700-cp.c` after this change | SHA-256 `0f25f4b3e8814e94084d43f30f7637be68ed9b49f0c9cd553efb1f607f266d1f` |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `75f48352585f6155e9c57a5621a89c432cb106ff7274482e7ba0fcacea69a6b5` |
| `tests/test_a6700_cp_camtdl.py` (new) | SHA-256 `fb5e2d362dfc935456dc106c913522fb5035deab5a20934da6114dc962f66e6e` |

The binary is snapshotted at
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-f7f1e113`. The build used the
serialized `install_machine.sh` + `ninja` workflow over the shared tree (the build lock
covered only those two steps); the AP machine `sony-a6700.c` was not modified. QEMU
execution itself was not serialized against other agents' QEMUs: each run below started
immediately, completed inside its timeout and left its own receipt. Every run names that
snapshot and the observer-free runner `$HOME/qemu-a6700-build/venv/bin/python -m
tools.research.a6700_cp_run` (no gdbstub, no stepping; only the fail-closed stderr line
and the final HMP `pmemsave`). No new static analysis was needed: the contract is
E9262's measured census.

## 2. The contract

`hw/arm/sony-a6700-cp.c` gains one boolean property `cp-camtdl-window`, default
`false` in `instance_init`, two defines and one guarded plain-storage region [O
source]:

* `CP_CAMTDL_BASE = 0xF3400000`, `CP_CAMTDL_PAGE = 0x1000`; the
  `cp_create_regs(sysmem, "cp-camtdl-window", CP_CAMTDL_BASE, CP_CAMTDL_PAGE, false)`
  call creates **exactly one** 4 KiB region through the existing scaffold primitive:
  stored words, reset 0, whole-word writes, reads return the last written word
  [O source + A].
* **No exception word.** E9262 §4.6 records no read of the page anywhere in the image
  and no status/poll/ack/ISR path for it, so plain storage is exactly the guest's own
  view; unlike the ZPD page there is no ack a stored write could re-arm [O E9262, A
  for the contract].
* **Nothing else** [A, citing E9262 §7]: no hardware status bit, no interrupt, no
  clock/reset semantics (the AP-side `SUGI_CLK`/GPE traffic at `+0x80/+0x140/+0x280/
  +0x340`, E9205 §4, is not part of this contract), no transfer (the per-unit words
  `+0xA0..+0xB4` and `+0x00/+0x08` are programming only; the AIF port starts at
  `0xF3A2xxxx` are a different block), and no AP/CP merge.
* **No second page**: only `CP_CAMTDL_BASE` is created. `0xF3401000` (the `+0x1000`
  word of the class-adjacent helper `0x76DE84`, instance [U]), `0xF3402000` (the SYSV
  sub-block of the AP machine) and `0xF3403000..0xF340FFFF` stay unmapped and
  fail-closed [A]. No 0x10000-wide window.
* The contract comment cites E9262's census (the eight measured words with their PCs),
  the base construction bytes (`0x773124/0x773132` and `0x7734E2/0x7734EE`), the
  `CamTdl` identity (vptr `0x00D34284`, vtable `0x00D3427C`, typeinfo `0x00D342A0`,
  name `0x00CBAA60` = `N6Camera7CamCore6CamTdlE`) and the not-modelled list [O source].

The runner `tools/research/a6700_cp_run.py` gains `--cp-camtdl-window`, which appends
`,cp-camtdl-window=on` after `cp-zpd-window=on` (and before `cp-dmac-model=on`); the
default command carries no such option and stays byte-identical, and `summary.json`
records `cp_camtdl_window` [O source + tests].

## 3. Runs

All three runs used the E9228/E9245/E9257/E9258/E9261 flag set `--loader-exec
--pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2
--cp-aif-family 9 --cp-f348-window --cp-zpd-window --cores 4`, the same five preloads
and the snapshot `f7f1e113` [O].

| Run | Mode | Result | PC |
| --- | --- | --- | --- |
| `cp-run-200-camtdl-window` | fail-closed, `--cp-camtdl-window` | exit 2, **write `0xF3A2E804` val=0x440** | **`0x0054017C`** |
| `cp-run-201-camtdl-control` | fail-closed, no `--cp-camtdl-window` | exit 2, **write `0xF34000A0` val=0x2** | `0x0076DC24` |
| `cp-run-202-camtdl-diag` | `--mmio-stop off`, 20 s dump | exit 0 at the HMP quit; first unmapped `0xF3A2E804` | `0x0054017C` |

The measured stop with the page mapped is the **write of `0x440` to `0xF3A2E804` at PC
`0x0054017C`**, exactly the successor E9262 §8 predicted; there is exactly **one**
`UNMAPPED` line in `cp-run-200`'s `stderr.log` and no `0xF340` address in it [O]. The
control reproduces E9261 `cp-run-190` word for word (write `0xF34000A0` val 2, PC
`0x0076DC24`), so the new page is inert when off [O].

Fail-closed receipt lines [O]:

```
cp-run-200  a6700-cp: UNMAPPED write addr=0xf3a2e804 size=4 val=0x440 pc=0x0054017c
cp-run-201  a6700-cp: UNMAPPED write addr=0xf34000a0 size=4 val=0x2 pc=0x0076dc24
```

Exact command of `cp-run-200` (control `cp-run-201` is identical with the rundir
changed and `--cp-camtdl-window` removed):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-f7f1e113 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-200-camtdl-window \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window --cp-camtdl-window \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin
```

The resulting machine option string contains
`…,cp-f348-window=on,cp-zpd-window=on,cp-camtdl-window=on` [O `summary.json`].

## 4. Diagnostic (`cp-run-202`): page end state, boottime, next block

`--mmio-stop off`, `--dump-klog --dump-after 20`, one HMP `pmemsave` of
`0xF3400000:0x1000`. The run ends at the 20 s dump and the harness quit (exit 0, harness
end, not guest success); the first unmapped line is byte-identical to `cp-run-200`'s stop
[O].

**Measured end state** (`cp-camtdl.bin`, 4096 B, SHA-256
`88ecb8ceb7afe8ee0e6aa3d24085d8d8004cf0528049a51772beef3d6223bc27`) [O]:

| Offset | Value | E9262 §4.1 line |
| --- | --- | --- |
| `+0x000` | `0x00000008` | `0xF3400000`, PC `0x0076DE80` |
| `+0x008` | `0x00000008` | `0xF3400008`, PC `0x0076DE7E` |
| `+0x0A0` | `0x00000002` | `0xF34000A0`, PC `0x0076DC24` |
| `+0x0A4` | `0x00000003` | `0xF34000A4`, PC `0x0076DC3C` |
| `+0x0A8` | `0x00000002` | `0xF34000A8`, PC `0x0076DC30` |
| `+0x0AC` | `0x00000002` | `0xF34000AC`, PC `0x0076DC28` |
| `+0x0B0` | `0x00000003` | `0xF34000B0`, PC `0x0076DC40` |
| `+0x0B4` | `0x00000002` | `0xF34000B4`, PC `0x0076DC34` |
| every other word | `0x00000000` | no access |

Exactly eight non-zero words in the whole page, the guest's own measured stores of
E9262 §4.1, each with the decoded constructor value; the rest of the page is the
storage's reset zero. No value beyond E9262 is interpreted [O for the values, U for the
hardware meaning, E9262 §6/§9].

**First-unmapped list** (64 distinct addresses, full at 20 s) [O]. There is no
`0xF34xxxxx` line anywhere in the list; the first 12 are:

```
0xF3A2E804 0xF3A2E808 0xF3A2E818 0xF3A2E828 0xF382E008
0xF3A2F804 0xF3A2F808 0xF3A2F818 0xF3A2F828 0xF382F008
0xF3A58804 0xF3A58808
```

then `0xF3858008`, `0xF40A0804…`, `0xF3C80804…` and the rest - exactly E9262 §8's
predicted order with the eight `0xF3400xxx` entries removed [O/I]. The 64-entry list
being full at 20 s means later accesses are not logged, so absence from the list is not
proof of absence [O machine source]. The eight `0xF340` entries that E9261 `cp-run-192`
listed first are gone because the page answers them [O].

**Boottime / klog window.** All 96 `boottime` strings of `cp-run-202` are
**byte-identical** to E9261 `cp-run-192`'s (`diff` empty; SHA-256
`feb7a12bc66b64412bdba43a1b3721d15e2cca9191dbe9f41844553a04e5c7dc`, the same hash as
E9261 recorded), so line 87, `0:  2AC E  tsk_init end`, is unchanged as well [O]. The
klog ends in the same known data abort of the diagnostic policy (`DFSR 0x00000807`,
`DFAR 0x00000000`, E9224 §4); its only differences to `cp-run-192`'s klog strings are
the wall-clock ADC timeout microsecond values and one stack word, exactly as the earlier
diagnostics [O]. This is consistent with E9262 §4.6: the page has no reader, so no guest
decision can depend on it [I from §4.6, measured here].

Exact diagnostic command (`cp-run-202`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-f7f1e113 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-202-camtdl-diag \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window --cp-camtdl-window \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20 --dump-mem 0xF3400000:0x1000:cp-camtdl
```

## 5. Controls and limits

* The flag is the only difference between `cp-run-200` and `cp-run-201`: with it off the
  machine option string carries no `cp-camtdl-window` and the run reproduces E9261
  `cp-run-190`'s stop exactly [O]. A separate window-only default-configuration run was
  not made, so "the page alone is inert without the timer IRQ" is **[I]** from the guard
  being source-identical to the other scaffold windows, not a new measurement (same limit
  as E9258 §6/E9261 §5).
* The page is plain storage. The hardware meaning of every word, including the `2/3/2`
  per-unit values and the `8` pair, remains **[U]** (E9262 §6/§9); only the guest's own
  writes are answered. No hardware-set status, interrupt, clock acknowledgement or
  transfer is modelled, so a later path polling one would read 0 and could spin [A].
  Nothing in the recorded window polls the page [O].
* The no-exception-word rule is exactly the measured access set: E9262 §4.6 records no
  reader, so there is no ack word to fake and no rule to exercise beyond plain storage.
  The 20 s diagnostic is consistent with that (eight stored words, nothing else) but
  cannot by itself prove later code never reads the page [O for the dump, I for the
  census].
* `0xF3401000` (the `0x76DE84` mask), `0xF3402000` (AP SYSV) and
  `0xF3403000..0xF340FFFF` stay unmapped; E9262 §9.4's shared-page question and §9.3's
  `+0x1000` helper must be answered before any second page of this block is mapped [A].
* The diagnostic's continuation past `ADAM_BOOT` is the known data abort of the
  `--mmio-stop off` policy, not a boot success [O E9224 §4].

## 6. Files and tests

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (the `cp-camtdl-window`
property, `CP_CAMTDL_BASE`/`CP_CAMTDL_PAGE`, the guarded one-page `cp_create_regs`
call, the labeled `[O]/[A]` contract comment), `tools/research/a6700_cp_run.py`
(`--cp-camtdl-window`, the machine option, `summary.json` field `cp_camtdl_window`,
docstring), `tests/test_a6700_cp_camtdl.py` (new).

`$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_camtdl
tests.test_a6700_cp_zpd tests.test_a6700_cp_f348 tests.test_a6700_cp_aif_family
tests.test_a6700_cp_run -q`: **85 tests OK** (the 76 of E9261's focused set plus 9
new). The new tests cover:

* `test_default_command_is_byte_identical` - no `cp-camtdl-window` in the default
  command;
* `test_flag_appends_the_machine_option_after_the_zpd_window` - the machine option ends
  `…,cp-f348-window=on,cp-zpd-window=on,cp-camtdl-window=on`, and `cp-f348-window` +
  `cp-zpd-window` alone never add the camtdl page;
* `test_flag_precedes_the_dmac_model` - `,cp-camtdl-window=on,cp-dmac-model=on`;
* `test_camtdl_summary_field` / `test_summary_field_defaults_off` - the real `run()`
  against a stub QEMU records `cp_camtdl_window` true/false and the matching machine
  option;
* `test_page_is_exactly_the_one_measured_base` - source pin: `CP_CAMTDL_BASE` is
  `0xF3400000`, the only live `0xF340xxxx` literal is that base, no `cp_create_regs`
  call names a `0xF340` address, exactly one `cp-camtdl-window` creation exists, and no
  exception ops/ack define is added;
* `test_other_f340_pages_stay_unmapped` - source pin: `0xF3401000`, `0xF3402000` and
  `0xF3403000..0xF340FFFF` appear only in the description/comment and no live literal
  or 0x10000 window names them;
* `test_window_is_default_off_behind_its_own_guard` - default false, property
  registered, the creation behind `if (s->camtdl_window)`, one page
  (`CP_CAMTDL_PAGE`), no `0x10000` in the defines;
* `test_comment_cites_the_census_and_the_not_modelled_list` - the source cites E9262,
  `cp-run-192`, the `CamTdl` RTTI name, the measured PCs, "no exception word", the
  fail-closed pages and "No 0x10000-wide window and no second page".

Only the affected modules were run. Suite-wide knowledge-map/research-status
registration failures caused by this new evidence file are expected and are the
owner-side registration job (add `"E9263"` to `records` in
`docs/map/sources/qemu-a6700.toml`, then `knowledge_map build` and
`render_research_status --write`); the shared map, status and
`docs/a6700-cp/README.md` evidence index are outside this change's file set.

## 7. Next boundary

1. **`0xF3A2E804`** (write `0x440`, PC `0x0054017C`): the AIF port-start helper
   `FUN_00540130` and its five port bases (`0xF3A2E000`, `0xF3A2F000`, `0xF3A58800`,
   `0xF40A0800`, `0xF3C80000`), with each port page's `+0x008` read at `0x00B44894`
   (E9260 §6, E9262 §6). It needs its own measured census before any contract [A].
2. Then the measured order behind it: `0xF3A2E808` (read, `0x0054019E`),
   `0xF3A2E818`/`0xF3A2E828` (writes 1, `0x005401C0/C4`), `0xF382E008` (port API read,
   `0x00B44894`), then the `0xF3A2F804…`, `0xF3A58804…`, `0xF3858008`, `0xF40A0804…`,
   `0xF3C80804…` family and the diagnostic policy's data abort with `DFAR 0` at
   `ADAM_BOOT` (E9224 §4) [O measured order, A for the staging].
3. Not for the next change: `0xF3401000` (the `0x76DE84` mask) and E9262 §9.4's
   shared-page question must be answered before any second page of this block is ever
   mapped [A].

## 8. Receipts

```sh
# build (serialized lock around the shared tree only) and snapshot
LOCK=$HOME/qemu-a6700-build/.build-lock
while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
# f7f1e1135d8263013fbe2b38750eccaa0f7f848fd6ff499856587f5e608e6067
# -> artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-f7f1e113

# the three run commands are in §3 (200/201) and §4 (202)

# receipts
shasum -a 256 artifacts/a6700-boot/cp-run-200-camtdl-window/stderr.log
# f12f271ee254168fa53c183f99899fe44f6b9610acf31f2db449a107ad9240a3
shasum -a 256 artifacts/a6700-boot/cp-run-201-camtdl-control/stderr.log
# c283122f5c322b5d2ff2d68d72c1fceb4af9b95e1eaef5cc54cf344d7f4af5b1
shasum -a 256 artifacts/a6700-boot/cp-run-202-camtdl-diag/stderr.log
# 2ff1b5bb50621a4eae7192ee3d1866056af3ef7156e22bb938aa2d66468dacaa
shasum -a 256 artifacts/a6700-boot/cp-run-202-camtdl-diag/cp-camtdl.bin
# 88ecb8ceb7afe8ee0e6aa3d24085d8d8004cf0528049a51772beef3d6223bc27
shasum -a 256 artifacts/a6700-boot/cp-run-202-camtdl-diag/boottime.strings.txt
# feb7a12bc66b64412bdba43a1b3721d15e2cca9191dbe9f41844553a04e5c7dc
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-200-camtdl-window/stderr.log   # 1
grep -a UNMAPPED artifacts/a6700-boot/cp-run-201-camtdl-control/stderr.log    # 0xF34000A0
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-202-camtdl-diag/stderr.log      # 64 (list full)
grep -aic f340 artifacts/a6700-boot/cp-run-202-camtdl-diag/stderr.log         # 0
diff artifacts/a6700-boot/cp-run-202-camtdl-diag/boottime.strings.txt \
     artifacts/a6700-boot/cp-run-192-zpd-diag/boottime.strings.txt            # empty

# page end state (page-relative non-zero words) from cp-camtdl.bin
# +0x000=8 +0x008=8 +0x0A0=2 +0x0A4=3 +0x0A8=2 +0x0AC=2 +0x0B0=3 +0x0B4=2
# every other word 0

# focused tests
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_camtdl \
  tests.test_a6700_cp_zpd tests.test_a6700_cp_f348 tests.test_a6700_cp_aif_family \
  tests.test_a6700_cp_run -q                                                  # 85 OK
```
