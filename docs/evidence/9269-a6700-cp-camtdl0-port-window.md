# E9269 - ILCE-6700 CP: the counted `cp-camtdl-ports` AIC port family - implementation, the N=1 fail-closed move to `0xF3A2F804`, and the N=5 page/list diagnostic

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or host
`/dev/mem` access. Implements the family proposal of
[E9268](9268-a6700-cp-camtdl0-port-family.md) §7, which **supersedes** the single-page
proposal of [E9266](9266-a6700-cp-f382e000-block.md) §7 (E9266's page census stays the
source for `0xF382E000`). The superseded single-page mechanism is not kept in the tree.
Labels: **[O]** observed in bytes, disassembly, machine source or a recorded guest
measurement; **[I]** inference; **[A]** assumption (a chosen value, not derived);
**[U]** unknown.

**Result.** One opt-in counted machine property `cp-camtdl-ports=N` (N `0..5`, default `0`,
out-of-range refused like `cp-aif-family`) maps **exactly the first N pages of the measured
order** - `0xF382E000`, `0xF382F000`, `0xF3858000`, `0xF40A0000`, `0xF3C80000` - as
independent 4 KiB plain-storage regions: word-addressable, reset 0, writes read back, **no
exception word**, no status/clock/interrupt, no alias region. With the
E9228/E9245/E9257/E9258/E9261/E9263/E9265 flag set and N=1 the fail-closed stop leaves the
family and becomes the **write of `0x440` to `0xF3A2F804`, PC `0x0054017C`**
[O measured] - exactly E9268 §8's prediction. The 20 s N=5 diagnostic with five HMP page
dumps records the five pages holding **exactly** E9268 §7.1 check 4's end states
(`+0x08 = 0x1111 / 0x1111 / 0x1111 / 0x111111 / 0x1101` plus the two dual-role pages'
`+0x804 = 0x660 / 0x19E`, `+0x818 = 1`, `+0x828 = 1`), and the first-unmapped list loses
every `0xF382E/0xF382F/0xF3858/0xF40A/0xF3C8` address: it starts at `0xF3A2F804` and then
the still-unmapped sibling AIF words and `0xF3410158` [O].

**Superseded receipts.** The three runs of the earlier single-page attempt
(`cp-run-220-camtdl0-port-window`, `cp-run-221-camtdl0-port-control`,
`cp-run-222-camtdl0-port-diag`, snapshot `36474d49`) are preserved unchanged. They measured
the same `0xF382E008 -> 0xF3A2F804` move with the boolean flag, but that mechanism was
removed from the tree when E9268 landed; they are kept as history, not as this contract's
acceptance. `cp-run-221` (flag off) remains the N=0 control receipt in substance: its
machine option string is byte-identical to the current default (no
`cp-camtdl0-port-window`, no `cp-camtdl-ports`) and it stops at `0xF382E008` [O §3].

## 1. Inputs and identities

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (unchanged, re-verified by `summary.json`) |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` after this change | SHA-256 `062bde3a9f1122ac0c4298fa8e31f650bd3413a4e773c567471184c13ecf4f72` |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` before this change (E9265 state read by E9266/E9268) | SHA-256 `be8c73e3c126f3078b7193d42f4a0b15bcc8f669c9bb49e5e5affe344fea1a2d` |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `9aab33a5a0e9709ee1acbaa9770114bd4f216dc5184615e98bb55f103b66690a` |
| `tools/research/a6700_cp_run.py` before this change (E9265 state) | SHA-256 `16b2e3d14c5937efa2af6a49455acfa00f2bc7eea9a4403c47518af1a3633e71` |
| `tests/test_a6700_cp_camtdl0_port.py` (new/rewritten) | SHA-256 `cd382a3a587e3fc2917d43908db34636cbb01f15ac12382aad65de41f0cee3c5` |
| QEMU (this change) | `4005965dafb4dce0ddea64a75331d3bda44e50b476b5559289e60d89bb37f4aa` |
| QEMU snapshot | `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-4005965d` |
| QEMU (superseded single-page runs 220/221/222) | `36474d49b7260ed060019673ed29686d6aea9f02cdd22c57b435ff9a81551644` |
| Preloads (same five as E9261/E9263/E9265) | `Backup-mapB.bin` `dd907143…`, `DmmCfg.bin` `c1d7f0aa…`, `rec-table.bin` `752c3231…`, `bksb.bin` `93309381…`, `loader_spi.bin` `314d372d…`, `MIS.bin` `4cd3e9bc…`, `tomco.txt` `02b202a9…` |

Build: the serialized `install_machine.sh` + `ninja` workflow over the shared tree (the lock
covered only those two steps); the AP machine `sony-a6700.c` was not modified by this change.
QEMU execution was not serialized against other agents' QEMUs; each run started immediately,
completed inside its timeout and left its own receipt. Every run names that snapshot and the
observer-free runner `$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run`
(no gdbstub, no stepping; only the fail-closed stderr line and the final HMP `pmemsave`).

## 2. The contract

`hw/arm/sony-a6700-cp.c` gains one `uint32` property `cp-camtdl-ports` (default `0` in
`instance_init`, refused above `CP_CAMTDL_PORTS_PAGES` inside the setter with
`cp-camtdl-ports must be 0..%d`, the same shape as `cp-aif-family`), one page constant and
one measured base array [O source]:

* `#define CP_CAMTDL_PORTS_PAGES 5`, `#define CP_CAMTDL_PORTS_PAGE 0x1000`, and
  `static const hwaddr cp_camtdl_ports_bases[CP_CAMTDL_PORTS_PAGES]` = `0xF382E000`,
  `0xF382F000`, `0xF3858000`, `0xF40A0000`, `0xF3C80000` - the measured first-touch order of
  E9268 §2/§3.1 [O].
* The guarded loop `for (unsigned i = 0; i < s->camtdl_ports; i++)` creates
  **exactly one 4 KiB region per increment** through
  `cp_create_regs(sysmem, "cp-camtdl-ports<i>", cp_camtdl_ports_bases[i],
  CP_CAMTDL_PORTS_PAGE, false)` - stored words, reset 0, whole-word writes, reads return the
  last written word, no set/clr aliasing [O source + A].
* **No exception word** and no alias region. E9268 §3.4: the only reached word `base+0x08` is
  a read-modify-write (`0xB4486E` at PCs `0x00B44894`/`0x00B4489C`/`0x00B448A2`), no
  measured read is branched on, and every branch on a status/descriptor word is a single
  test inside the `TdlAif` start/stop/set-func family, which the boot window does not reach.
  The two dual-role pages `0xF40A0000`/`0xF3C80000` are mapped **once** as one page each,
  with disjoint columns (`+0x000..0x01C` port fields, `+0x200..0x4EC` secondary descriptors,
  `+0x800..0x874` AIF control) [O E9268 §5.1/§5.2, A for the storage model].
* **Register names** (firmware's own, from the AIF dump `0x50B760`, E9266 §4.3/§4.4,
  E9268 §3.2): primary words `AIF_INT_STAT +0x00`, `AIF_INT_RAW +0x04`,
  `AIF_INT_ENABLE +0x08`, `AIF_INT_STAT2 +0x10`, `AIF_INT_RAW2 +0x14`,
  `AIF_INT_ENABLE2 +0x18`; each secondary block (`sec = base + 0x200 + 0x80*field`)
  `AIF_DMA<field>` with `_CTRL +0x00`, `_STAT +0x04`, `_FIFO +0x08`, `_PADDING +0x0C`,
  `_CUADRS +0x10`, `_CONFIG +0x14`, `_EXADRS +0x18`, `_REVISION +0x1C`, `_BASE +0x20`,
  `_SIZE +0x24`, `_OFS0..3/_LOOP0..3 +0x28..+0x44`, `_RPTLOOP/_RPTADR1..3 +0x50..+0x5C`,
  `_LIMIT +0x60`, `_EXRPTADR1..3 +0x64..+0x6C`. Port rows per page (E9268 §2): CAMTDL0
  ports 24/25/10/11, CAMTDL1 26/27/12/13, CAMTDL2 28/29/14/15, G3_TDL 67..72, G4_TDLLV
  81/82/83, all from the port table `0x010E391C` / name table `0x010E50D4`, with
  `shift = 4 * field` [O]. Composed `+0x08` end state per page: `0x1111`, `0x1111`,
  `0x1111`, `0x111111`, `0x1101` [I from the registrations, measured in §4].
* **Explicitly not modelled** [A, E9268 §7]: no hardware status (the primary
  `AIF_INT_STAT/RAW/STAT2/RAW2` and the DMA `_STAT`/`_FIFO` hardware-set bits stay 0 until
  the guest writes them, and no AIF interrupt is raised for the enabled ports); no
  busy/run/error flag; no transfer (the `_EXADRS`, `_BASE`, `_SIZE`, `_OFS*`, `_LOOP*`,
  `_RPTLOOP`, `_RPTADR*`, `_EXRPTADR*` words and the AIF `+0x830..+0x874` window are
  programming only); no clock gate; no interrupt; no sibling AIF group page
  `0xF3A2E000` (E9264) / `0xF3A2F000` / `0xF3A58000`; no `0x10000`-wide or 32 KiB window;
  and no aliasing claim between `0xF3A2Exxx` and `0xF382Exxx` (E9268 §5: independent
  storage is observationally equivalent for every recorded/static CP decision).

The runner `tools/research/a6700_cp_run.py` gains `--cp-camtdl-ports N`, which appends
`,cp-camtdl-ports=N` after `,cp-tdlaif-window=on` and before `,cp-dmac-model=on` **only when
N > 0** (the default command stays byte-identical), refuses `N` outside `0..5` in
`build_cmd`, and records `cp_camtdl_ports` in `summary.json` [O source + tests].

## 3. Runs

All runs used the E9228/E9245/E9257/E9258/E9261/E9263/E9265 flag set `--loader-exec
--pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2
--cp-aif-family 9 --cp-f348-window --cp-zpd-window --cp-camtdl-window --cp-tdlaif-window
--cores 4`, the same five preloads and the snapshot `4005965d` [O].

| Run | Mode | Result | PC |
| --- | --- | --- | --- |
| `cp-run-223-camtdl-ports-n1` | fail-closed, `--cp-camtdl-ports 1` | exit 2, **write `0xF3A2F804` val=0x440** | **`0x0054017C`** |
| `cp-run-224-camtdl-ports-n5-diag` | `--cp-camtdl-ports 5`, `--mmio-stop off`, 20 s dump | exit 0 at the HMP quit; first unmapped `0xF3A2F804` | `0x0054017C` |
| `cp-run-221-camtdl0-port-control` (superseded snapshot, §0) | fail-closed, N=0 | exit 2, **read `0xF382E008` val=0x0** | `0x00B44894` |

The measured fail-closed move with N=1 is exactly E9268 §8's prediction: the four CAMTDL0
registrations all land on `0xF382E008`, the page answers them, and the open continues to
group 1's AIF page (`0xB9289A` builds `0xF3A2F000`, `0x54014E` selects `0x440`, `0x54017C`
stores it) [O]. There is exactly **one** `UNMAPPED` line in `cp-run-223`'s `stderr.log`, and
no `0xF382E/0xF382F/0xF3858/0xF40A/0xF3C8` line in it [O].

Fail-closed receipt lines [O]:

```
cp-run-221  a6700-cp: UNMAPPED read addr=0xf382e008 size=4 val=0x0 pc=0x00b44894
cp-run-223  a6700-cp: UNMAPPED write addr=0xf3a2f804 size=4 val=0x440 pc=0x0054017c
cp-run-224  a6700-cp: UNMAPPED write addr=0xf3a2f804 size=4 val=0x440 pc=0x0054017c
```

`cp-run-223`'s machine option string ends
`…,cp-camtdl-window=on,cp-tdlaif-window=on,cp-camtdl-ports=1,cp-preload=…`; the control's
carries neither family option [O `summary.json`].

**N=2..5 do not move the fail-closed stop** (E9268 §7.1 check 2): the next address
`0xF3A2F804` is the sibling AIF page, not a family page, so the family's increments are only
observable in the `--mmio-stop off` diagnostic of §4. No separate fail-closed runs for
N=2..5 were made, and none are needed for that reason [A from the measured order].

## 4. Diagnostic (`cp-run-224`, N=5): page end states, list, boottime

`--mmio-stop off`, `--dump-klog --dump-after 20`, five HMP `pmemsave` windows of 4 KiB. The
run ends at the 20 s dump and the harness quit (exit 0, harness end, not guest success); the
first unmapped line is identical to `cp-run-223`'s stop [O].

**Measured end state** [O]. Every page is 4096 B; only the words below are non-zero, every
other word is 0:

| Page | Dump file | SHA-256 | Non-zero words | E9268 §7.1 prediction |
| --- | --- | --- | --- | --- |
| `0xF382E000` | `cp-camtdl-ports-0.bin` | `e2b00a3300572d1ee36332d92fcf6877d8af86a793358383522b39d9ac5d48b7` | `+0x08 = 0x00001111` | `+0x08 = 0x1111` ✓ |
| `0xF382F000` | `cp-camtdl-ports-1.bin` | `e2b00a3300572d1ee36332d92fcf6877d8af86a793358383522b39d9ac5d48b7` | `+0x08 = 0x00001111` | `+0x08 = 0x1111` ✓ |
| `0xF3858000` | `cp-camtdl-ports-2.bin` | `e2b00a3300572d1ee36332d92fcf6877d8af86a793358383522b39d9ac5d48b7` | `+0x08 = 0x00001111` | `+0x08 = 0x1111` ✓ |
| `0xF40A0000` | `cp-camtdl-ports-3.bin` | `dc1e45cbd873ae4f15c3ae9c61338da095fd335b8e2883f47dd845c2db20d95a` | `+0x08 = 0x00111111`, `+0x804 = 0x00000660`, `+0x818 = 1`, `+0x828 = 1` | `+0x08 = 0x111111`, `+0x804 = 0x660`, `+0x808 = 0`, `+0x818 = 1`, `+0x828 = 1` ✓ |
| `0xF3C80000` | `cp-camtdl-ports-4.bin` | `3194edb34713741b44dead25386f8276e667fd628cec270219ceb29df598b49e` | `+0x08 = 0x00001101`, `+0x804 = 0x0000019E`, `+0x818 = 1`, `+0x828 = 1` | `+0x08 = 0x1101`, `+0x804 = 0x19E`, `+0x808 = 0`, `+0x818 = 1`, `+0x828 = 1` ✓ |

The three pure pages are byte-identical to each other, which is expected from the same
four-field registration on each. The `+0x08` compositions are the guest's own four/six/three
read-modify-write triples; `+0x804/+0x818/+0x828` on the two dual-role pages are the AIF open
writes of the same `FUN_00540130` call; `+0x808` is the guest's own zero read-modify-write, so
it stays 0. No other word was written, so every non-zero value is explained by a logged PC
and no model invention appears [O values, U hardware meaning, E9268 §3.4/§9].

**First-unmapped list** (64 distinct addresses, full at 20 s) [O]. There is **no**
`0xF382E/0xF382F/0xF3858/0xF40A/0xF3C8` line anywhere in the list; the first 14 are:

```
0xF3A2F804 0xF3A2F808 0xF3A2F818 0xF3A2F828
0xF3A58804 0xF3A58808 0xF3A58818 0xF3A58828
0xF3410158 0xF34100A0 0xF34100A8 0xF34100AC
0xF34100B0 0xF3412004
```

then the rest of the `0xF341xxxx`/`0xF3820xxx` family and the diagnostic data abort - the
measured order of E9268 §8 with the whole family removed: `0xF3A2F804` first (not in the
family), the two sibling AIF pages still unmapped, and the `0xF3410158` constructor word
after them [O list, I staging evidence]. The 64-entry list being full at 20 s means later
accesses are not logged, so absence from the list is not proof of absence [O machine source].

**Boottime / klog window.** All 96 `boottime` strings are present and their **content is
identical** to E9261 `cp-run-192` and E9265 `cp-run-212`: `diff <(sort …)` is empty, sorted
SHA-256 `1a9d993852aced4a382168549c7649586b9fc41575c23dc43be5c293fbf69515`, so line 87,
`0:  2AC E  tsk_init end`, is unchanged [O]. The raw file
(`319b4d45b36be269b9f333d732f29ac22fd98179bc98e79e32a1dd8955a5bb22`) differs from
`feb7a12b…` only in the **order** of the last two lines (`3: Exception detected from other
core` before vs after the monitor line) - a measured multi-core interleave of the exception
report, not a content change [O diff]. The klog strings differ from `cp-run-212`'s in exactly
the known lines: the wall-clock `[ADC_DEBUG]` timeout microseconds (channels 0/1) and one
stack word (`0x00051230` vs `0x000980bc`), the same diagnostic-policy difference E9263 §4 and
E9265 §4 recorded; the klog still ends in the same data abort (`DFSR 0x00000807`,
`DFAR 0x00000000`, E9224 §4) [O]. This is consistent with E9268 §3.4: no guest decision
consumes a value read from the family pages [I from §3.4, measured here].

## 5. Tests

`$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_camtdl0_port
tests.test_a6700_cp_run tests.test_a6700_cp_camtdl` - **all OK** (12 new + the two earlier
modules). The new module covers: the default command byte-identical; `,cp-camtdl-ports=N`
after the tdlaif window and before the dmac model for every N in 1..5; out-of-range values
refused both in `build_cmd` and by the CLI; `summary.json` `cp_camtdl_ports` = 3 and the
matching option, and 0 with no option; the exact five-page order read from the array; the
count guard (`i < s->camtdl_ports`, `uint32` property, `n > CP_CAMTDL_PORTS_PAGES`, default
0); exactly one creation site through the array and no `cp_create_regs` call naming a family
page literally; live family literals equal exactly the five pages plus the pre-existing
E9237 page `0xF3822000`; no live `0xF3A2F000/0xF3A58000`, no second `0xF3A2xxxx` literal
beyond E9265's `0xF3A2E000`, no `0x10000`; and the comment citations (E9268/E9266/E9265,
the port table, the two register-name sets, the measured PCs, "no exception word",
`0xF3A2F804`).

**Open issue (owner-side, outside this change's file set).**
`tests/test_a6700_cp_tdlaif.py::test_other_regions_stay_unmapped` still pins the five AIC port
pages as fail-closed in live code (`assertNotIn("0xF382E", bare)` and the `0xF382F`,
`0xF3858`, `0xF40A0`, `0xF3C80` siblings). That premise is superseded by this change, so the
test now fails on that single assertion. The minimal fix is to drop those five prefixes from
its live-literal loop (the pages are now mapped by `cp-camtdl-ports`); the file belongs to the
E9264/E9265 change and was not edited here.

## 6. Next boundary

1. **`0xF3A2F804`** (write `0x440`, PC `0x0054017C`): the sibling AIF group page
   `0xF3A2F000`, the next measured address. It is **not** in this family (E9268 §3.1/§8) and
   needs its own census/contract like E9264's page 0; `0xF3A58000` follows.
2. Then the family's N=2..5 increments become observable in fail-closed mode in the measured
   order `0xF382F008` -> `0xF3858008` -> `0xF40A0008` -> `0xF3C80008`, and only then
   `0xF3410158` (write 1, PC `0x0076CA86`, E9237 §6) [O order].
3. Not for the next change: the aliasing question of E9268 §9.1/§5 (evidence [U]), the
   `TdlAif` start/stop/set-func methods (unreached, gated by `client+9`), and the
   `0xF3480000`/`0xF3410000`/`0xF3820000` control pages.

## 7. Receipts

```sh
# image
shasum -a 256 artifacts/a6700-boot/cp-fw/cpapp-b.bin
# 61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559

# build (serialized lock around the shared tree only) and snapshot
LOCK=$HOME/qemu-a6700-build/.build-lock
while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
# 4005965dafb4dce0ddea64a75331d3bda44e50b476b5559289e60d89bb37f4aa
# -> artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-4005965d

# fail-closed N=1 (cp-run-223)
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-4005965d \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-223-camtdl-ports-n1 \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window --cp-camtdl-window --cp-tdlaif-window \
  --cp-camtdl-ports 1 \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin
# 2; verdict exited; stop write addr=0xf3a2f804 size=4 pc=0x0054017c

# N=5 diagnostic with five page dumps (cp-run-224): same command with
#   --cp-camtdl-ports 5 --timeout 45 --mmio-stop off --dump-klog --dump-after 20
#   --dump-mem 0xF382E000:0x1000:cp-camtdl-ports-0
#   --dump-mem 0xF382F000:0x1000:cp-camtdl-ports-1
#   --dump-mem 0xF3858000:0x1000:cp-camtdl-ports-2
#   --dump-mem 0xF40A0000:0x1000:cp-camtdl-ports-3
#   --dump-mem 0xF3C80000:0x1000:cp-camtdl-ports-4
# 0; verdict exited; stop write addr=0xf3a2f804 size=4 pc=0x0054017c

# receipts
shasum -a 256 artifacts/a6700-boot/cp-run-223-camtdl-ports-n1/stderr.log
# 50ab738d3377a00f2d5526d2ba50abed62115057d2f3da84796f0610ed28e66d
shasum -a 256 artifacts/a6700-boot/cp-run-224-camtdl-ports-n5-diag/stderr.log
# 6c696da516ed9ebc350480cba4331121c021b625c5c8d6bba8fd09b8ab137417
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-223-camtdl-ports-n1/stderr.log   # 1
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-224-camtdl-ports-n5-diag/stderr.log  # 64 (list full)
grep -aEi 'addr=0x(f382e|f382f|f3858|f40a|f3c8)' \
  artifacts/a6700-boot/cp-run-224-camtdl-ports-n5-diag/stderr.log               # no line
diff <(sort artifacts/a6700-boot/cp-run-224-camtdl-ports-n5-diag/boottime.strings.txt) \
     <(sort artifacts/a6700-boot/cp-run-192-zpd-diag/boottime.strings.txt)         # empty
sort artifacts/a6700-boot/cp-run-224-camtdl-ports-n5-diag/boottime.strings.txt | shasum -a 256
# 1a9d993852aced4a382168549c7649586b9fc41575c23dc43be5c293fbf69515

# focused tests
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_camtdl0_port \
  tests.test_a6700_cp_run tests.test_a6700_cp_camtdl -q                          # OK
```

Registration of this record in `docs/map/sources/qemu-a6700.toml` (add `"E9269"` to
`records`, then `knowledge_map build` and `render_research_status --write`) is the
owner-side shared-file job; the map, the status page and `docs/a6700-cp/README.md` are
outside this change's file set.
