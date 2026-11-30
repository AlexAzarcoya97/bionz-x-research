# E9265 - ILCE-6700 CP: the measured `cp-tdlaif-window` contract, the one `TDL::TdlAif` CAMTDL0 page `0xF3A2E000`, and the `0xF382E008` successor

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or
host `/dev/mem` access. Implements the proposal of
[E9264](9264-a6700-cp-f3a2e800-block.md) §7 (the census behind the stop
[E9263](9263-a6700-cp-camtdl-window.md) reached at `0xF3A2E804`, write `0x440`, PC
`0x0054017C`). Labels: **[O]** observed in bytes, disassembly, machine source or a
recorded guest measurement; **[I]** inference; **[A]** assumption (a chosen value, not
derived); **[U]** unknown.

**Result.** An opt-in boolean machine property `cp-tdlaif-window` (default off) maps
**exactly the one measured 4 KiB page `0xF3A2E000`** - the `TDL::TdlAif` AIF
group-control page of the CAMTDL0 group - as plain storage: word-addressable, reset 0,
writes read back, **no exception word**, no side effects, no status/clock/interrupt.
With the E9228/E9245/E9257/E9258/E9261/E9263 flag set plus the new window, the
fail-closed stop leaves the page and becomes the **read of `0xF382E008` (value `0x0`,
PC `0x00B44894`)** - exactly the successor E9264 §8 predicted [O measured]. The control
without the flag still stops at the write of `0x440` to `0xF3A2E804` at PC
`0x0054017C` [O]. The 20 s diagnostic's page dump of `0xF3A2E000:0x1000` holds exactly
the three non-zero words of E9264 §7.1 check 3 (`+0x804 = 0x440`, `+0x818 = 1`,
`+0x828 = 1`; `+0x808` is the guest's own composed `0`) and zero everywhere else, and
all 96 `boottime` strings including `0:  2AC E  tsk_init end` are byte-identical to
E9261 `cp-run-192` [O].

## 1. Inputs and identities

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (re-verified) |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/tomco.txt` (default) | SHA-256 `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `cp-fw/loader_spi.bin` / `MIS.bin` | `314d372d…` / `4cd3e9bc…` (E9223 §1) |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c3231…` / `93309381…` (E9223 §1) |
| QEMU (this change) | `88f875ebed83486e28025613d40c50cce23717ed9457e1fa539d26ad61c3da5d` |
| QEMU (E9263 final, without this change) | `f7f1e1135d8263013fbe2b38750eccaa0f7f848fd6ff499856587f5e608e6067` |
| `hw/arm/sony-a6700-cp.c` after this change | SHA-256 `be8c73e3c126f3078b7193d42f4a0b15bcc8f669c9bb49e5e5affe344fea1a2d` |
| `hw/arm/sony-a6700-cp.c` before this change (E9264 read-only identity) | SHA-256 `0f25f4b3e8814e94084d43f30f7637be68ed9b49f0c9cd553efb1f607f266d1f` |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `16b2e3d14c5937efa2af6a49455acfa00f2bc7eea9a4403c47518af1a3633e71` |
| `tools/research/a6700_cp_run.py` before this change (E9264 read-only identity) | SHA-256 `75f48352585f6155e9c57a5621a89c432cb106ff7274482e7ba0fcacea69a6b5` |
| `tests/test_a6700_cp_tdlaif.py` (new) | SHA-256 `03eb7be9d6580360199e8ef011ed4214c094387a9e85a3bc9aeef33fcd661bb2` |

The binary is snapshotted at
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-88f875eb`. The build used the
serialized `install_machine.sh` + `ninja` workflow over the shared tree (the build lock
covered only those two steps); the AP machine `sony-a6700.c` was not modified. QEMU
execution itself was not serialized against other agents' QEMUs: each run below started
immediately, completed inside its timeout and left its own receipt. Every run names that
snapshot and the observer-free runner `$HOME/qemu-a6700-build/venv/bin/python -m
tools.research.a6700_cp_run` (no gdbstub, no stepping; only the fail-closed stderr line
and the final HMP `pmemsave`). No new static analysis was needed: the contract is
E9264's census.

## 2. The contract

`hw/arm/sony-a6700-cp.c` gains one boolean property `cp-tdlaif-window`, default
`false` in `instance_init`, two defines and one guarded plain-storage region [O source]:

* `CP_TDLAIF_BASE = 0xF3A2E000`, `CP_TDLAIF_PAGE = 0x1000`; the
  `cp_create_regs(sysmem, "cp-tdlaif-window", CP_TDLAIF_BASE, CP_TDLAIF_PAGE, false)`
  call creates **exactly one** 4 KiB region through the existing scaffold primitive:
  stored words, reset 0, whole-word writes, reads return the last written word
  [O source + A].
* **Identity** [O, E9264 §2-§3]: `FUN_00540130` (the group open) is called five times
  from the CamTdl constructor chain `0x76DBFA -> 0xB92696 -> 0xB92880` with the five
  group bases `0xF3A2E000`, `0xF3A2F000`, `0xF3A58000`, `0xF40A0000`, `0xF3C80000`
  (`0xB92884..0xB928D2`; `0xB9288C` builds `0xF3A2E000`), and the five group objects at
  `0x019C9558 + idx*0x1FC` carry the `TDL::TdlAif` RTTI (`N3TDL6TdlAifE` at
  `0x00FBAA7B`, typeinfo `0x00E79964`, vtable `0x00E7992C`). The driver strings are
  `TDL: AIF[%d] pbl_aif_start error[%d]` (`0x540556`) and
  `TDL: TDL[%d] SetParamAif error[%x] m_mode[%d]` (`0x00FBA954`), and the debug dump
  labels the page's descriptor blocks `CAMTDL0 AifR0/R1/W0/W1` (`0x00F36B34..`).
* **Census** [O, E9264 §4.1]: four measured 4-byte accesses - `+0x804` write `0x440`
  PC `0x0054017C`, `+0x808` read PC `0x0054019E`, `+0x818` write 1 PC `0x005401C0`,
  `+0x828` write 1 PC `0x005401C4`; the static census is 25 distinct words on the same
  page up to `+0x874` plus the read-only `+0x200 + 0x80p` descriptor block that only
  the debug dump `0x0025E58E` reads, with no 1/2-byte access. Every read is a
  read-modify-write whose result is stored back and **no branch consumes a value read
  from the page** (E9264 §4.6).
* **No exception word.** Nothing in the image branches on a value read from the page,
  and the two RMW words (`+0x808`, the `+0x810..+0x828` triples) only ever store the
  guest's own composition, so plain storage is exactly the guest's view; there is no
  ack that a stored write could re-arm [O E9264 §4.6, A for the contract].
* **Explicitly not modelled** [A, citing E9264 §7]: no hardware status (the `+0x200`
  descriptor blocks stay 0 and the dump prints zeros), no transfer (the
  `+0x800/+0x804/+0x830..+0x874` words are programming only), no interrupt, no clock,
  and **no AIC page or sibling page**: `0xF382E000`, `0xF382F000`, `0xF3858000`
  (their `+0x008` field reads at PC `0x00B44894` are the next frontier), `0xF3A2F000`,
  `0xF3A58000`, and `0xF40A0000` / `0xF3C80000` (both an AIF group page and the base of
  the `G3_TDL`/`G4_TDLLV` AIC port rows) stay unmapped and fail-closed. No
  0x10000-wide window and no aliasing claim between `0xF3A2Exxx` and `0xF382Exxx`
  (E9264 §9.1).

The runner `tools/research/a6700_cp_run.py` gains `--cp-tdlaif-window`, which appends
`,cp-tdlaif-window=on` after `cp-camtdl-window=on` (and before `cp-dmac-model=on`); the
default command carries no such option and stays byte-identical, and `summary.json`
records `cp_tdlaif_window` [O source + tests].

## 3. Runs

All three runs used the E9228/E9245/E9257/E9261/E9263 flag set `--loader-exec
--pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2
--cp-aif-family 9 --cp-f348-window --cp-zpd-window --cp-camtdl-window --cores 4`, the
same five preloads and the snapshot `88f875eb` [O].

| Run | Mode | Result | PC |
| --- | --- | --- | --- |
| `cp-run-210-tdlaif-window` | fail-closed, `--cp-tdlaif-window` | exit 2, **read `0xF382E008` val=0x0** | **`0x00B44894`** |
| `cp-run-211-tdlaif-control` | fail-closed, no `--cp-tdlaif-window` | exit 2, **write `0xF3A2E804` val=0x440** | `0x0054017C` |
| `cp-run-212-tdlaif-diag` | `--mmio-stop off`, 20 s dump | exit 0 at the HMP quit; first unmapped `0xF382E008` read | `0x00B44894` |

The measured stop with the page mapped is the **read of `0xF382E008` (value `0x0`) at
PC `0x00B44894`** - the AIC 4-bit-field RMW (`0xB4486E` -> `0xB44894`) inside the
`0xB930A4` port registration for port `0x18` (`G1_CAMTDL0_R0`), i.e. the next access of
the same `FUN_00540130` open - exactly the successor E9264 §8 predicted [O]. There is
exactly **one** `UNMAPPED` line in `cp-run-210`'s `stderr.log`, and no `0xF3A2Exxx`
line in it [O]. The control reproduces E9263 `cp-run-200`'s stop word for word (write
`0xF3A2E804` val `0x440`, PC `0x0054017C`), so the new page is inert when off [O]; the
two `stderr.log` files differ only in the interleaving order of the AP machine's
multi-core `A6700GICDBG` debug lines (same lines, different order between runs), never
in the `UNMAPPED` line [O].

Fail-closed receipt lines [O]:

```
cp-run-210  a6700-cp: UNMAPPED read addr=0xf382e008 size=4 val=0x0 pc=0x00b44894
cp-run-211  a6700-cp: UNMAPPED write addr=0xf3a2e804 size=4 val=0x440 pc=0x0054017c
cp-run-212  a6700-cp: UNMAPPED read addr=0xf382e008 size=4 val=0x0 pc=0x00b44894
```

Exact command of `cp-run-210` (control `cp-run-211` is identical with the rundir
changed and `--cp-tdlaif-window` removed):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-88f875eb \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-210-tdlaif-window \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window --cp-camtdl-window --cp-tdlaif-window \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin
```

The resulting machine option string contains
`…,cp-f348-window=on,cp-zpd-window=on,cp-camtdl-window=on,cp-tdlaif-window=on,cp-preload=…`
[O `summary.json`].

## 4. Diagnostic (`cp-run-212`): page end state, boottime, next block

`--mmio-stop off`, `--dump-klog --dump-after 20`, one HMP `pmemsave` of
`0xF3A2E000:0x1000`. The run ends at the 20 s dump and the harness quit (exit 0,
harness end, not guest success); the first unmapped line is byte-identical to
`cp-run-210`'s stop [O].

**Measured end state** (`cp-tdlaif.bin`, 4096 B, SHA-256
`768414cd5224c8713115b168aa56b3cfca499851fb3245a6dec0219db3361311`) [O]:

| Offset | Value | E9264 §4.1 measured access |
| --- | --- | --- |
| `+0x804` | `0x00000440` | write `0x440`, PC `0x0054017C` |
| `+0x818` | `0x00000001` | write 1, PC `0x005401C0` |
| `+0x828` | `0x00000001` | write 1, PC `0x005401C4` |
| `+0x808` | `0x00000000` | read-modify-write at PC `0x0054019E`/`0x005401AE`: read 0, `bic` bits 0/4, store 0 |
| every other word | `0x00000000` | no access in the window (incl. the `+0x200` descriptor blocks) |

Exactly three non-zero words in the whole page, the guest's own measured stores, each
explained by a logged PC; `+0x808` is the guest's own composed value (two `bic`s over a
reset-zero read), not a model invention. The rest of the page is the storage's reset
zero. No value beyond E9264 is interpreted [O for the values, U for the hardware
meaning, E9264 §5/§9].

**First-unmapped list** (64 distinct addresses, full at 20 s) [O]. There is no
`0xF340xxxx` and no `0xF3A2Exxx` line anywhere in the list; the first 12 are:

```
0xF382E008
0xF3A2F804 0xF3A2F808 0xF3A2F818 0xF3A2F828 0xF382F008
0xF3A58804 0xF3A58808 0xF3A58818 0xF3A58828 0xF3858008
0xF40A0804
```

then `0xF40A0808/0818/0828`, `0xF40A0008`, `0xF3C80804…` and the rest - exactly E9264
§8's predicted order with the four `0xF3A2E` words removed [O/I]. The 64-entry list
being full at 20 s means later accesses are not logged, so absence from the list is not
proof of absence [O machine source]. The four `0xF3A2E8xx` entries that E9263
`cp-run-202` listed first are gone because the page answers them [O].

**Boottime / klog window.** All 96 `boottime` strings of `cp-run-212` are
**byte-identical** to E9261 `cp-run-192`'s (`diff` empty; SHA-256
`feb7a12bc66b64412bdba43a1b3721d15e2cca9191dbe9f41844553a04e5c7dc`, the same hash as
E9261/E9263 recorded), so line 87, `0:  2AC E  tsk_init end`, is unchanged as well [O].
The klog strings differ from `cp-run-192`'s in exactly six lines: the wall-clock
`[ADC_DEBUG]` timeout microseconds (channels 0/1) and one stack word
(`0x000980bc` vs `0x00053a35`), the same known diagnostic-policy difference E9263 §4
recorded; the klog still ends in the same data abort (`DFSR 0x00000807`,
`DFAR 0x00000000`, E9224 §4) [O]. This is consistent with E9264 §4.6: no guest
decision consumes a value read from the page [I from §4.6, measured here].

Exact diagnostic command (`cp-run-212`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-88f875eb \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-212-tdlaif-diag \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window --cp-camtdl-window --cp-tdlaif-window \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20 --dump-mem 0xF3A2E000:0x1000:cp-tdlaif
```

## 5. Controls and limits

* The flag is the only difference between `cp-run-210` and `cp-run-211`: with it off the
  machine option string carries no `cp-tdlaif-window` and the run reproduces E9263
  `cp-run-200`'s stop exactly [O]. A separate window-only default-configuration run was
  not made, so "the page alone is inert without the timer IRQ" is **[I]** from the guard
  being source-identical to the other scaffold windows, not a new measurement (same
  limit as E9258 §6/E9261 §5/E9263 §5).
* The page is plain storage. The hardware meaning of every word, including the `0x440`
  mode word and the two channel-enable triples, remains **[U]** (E9264 §5/§9); only the
  guest's own writes are answered. No hardware-set status, interrupt, clock
  acknowledgement or transfer is modelled, so a later path polling one would read 0 and
  could spin [A]. Nothing in the recorded window branches on the page [O].
* The no-exception-word rule is exactly the measured access set: E9264 §4.6 records no
  branch on a page read, so there is no ack word to fake and no rule to exercise beyond
  plain storage. The 20 s diagnostic is consistent with that (three stored words plus
  the guest's own zero RMW result, nothing else) but cannot by itself prove later code
  never reads the page [O for the dump, I for the census].
* `0xF3A2F000`, `0xF3A58000`, `0xF382E000`, `0xF382F000`, `0xF3858000`, `0xF40A0000`
  and `0xF3C80000` stay unmapped and fail-closed; E9264 §8/§11 requires the AIC port
  page family to be decided once, together with its 4-bit-field word map and the
  aliasing question of E9264 §9.1, not folded into this page [A].
* The diagnostic's continuation past `ADAM_BOOT` is the known data abort of the
  `--mmio-stop off` policy, not a boot success [O E9224 §4].

## 6. Files and tests

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (the `cp-tdlaif-window`
property, `CP_TDLAIF_BASE`/`CP_TDLAIF_PAGE`, the guarded one-page `cp_create_regs`
call, the labeled `[O]/[A]` contract comment), `tools/research/a6700_cp_run.py`
(`--cp-tdlaif-window`, the machine option, `summary.json` field `cp_tdlaif_window`,
docstring), `tests/test_a6700_cp_tdlaif.py` (new).

`$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_tdlaif
tests.test_a6700_cp_camtdl tests.test_a6700_cp_zpd tests.test_a6700_cp_f348
tests.test_a6700_cp_aif_family tests.test_a6700_cp_run -q`: **94 tests OK** (the 85 of
E9263's focused set plus 9 new). The new tests cover:

* `test_default_command_is_byte_identical` - no `cp-tdlaif-window` in the default
  command;
* `test_flag_appends_the_machine_option_after_the_camtdl_window` - the machine option
  ends `…,cp-camtdl-window=on,cp-tdlaif-window=on`, and `--cp-camtdl-window` plus every
  earlier window never adds the tdlaif page;
* `test_flag_precedes_the_dmac_model` - `,cp-tdlaif-window=on,cp-dmac-model=on`;
* `test_tdlaif_summary_field` / `test_summary_field_defaults_off` - the real `run()`
  against a stub QEMU records `cp_tdlaif_window` true/false and the matching machine
  option;
* `test_page_is_exactly_the_one_measured_base` - source pin: `CP_TDLAIF_BASE` is
  `0xF3A2E000`, the only live `0xF3A2xxxx` literal is that base, no `cp_create_regs`
  call names a `0xF3A2` address, exactly one `cp-tdlaif-window` creation exists, and no
  exception ops/ack define is added;
* `test_other_regions_stay_unmapped` - source pin: the sibling AIF pages
  `0xF3A2F000`/`0xF3A58000` appear only in the description/comment and no live
  literal or 0x10000 window names them. The five AIC port pages
  `0xF382E000`/`0xF382F000`/`0xF3858000`/`0xF40A0000`/`0xF3C80000` are still
  named in this record's description/comment but are now legitimately created by
  the separate counted `cp-camtdl-ports=N` family of E9268/E9269, so this pin
  was narrowed to the two AIF pages and the family is covered by its own
  property and test file;
* `test_window_is_default_off_behind_its_own_guard` - default false, property
  registered, the creation behind `if (s->tdlaif_window)`, one page
  (`CP_TDLAIF_PAGE`), no `0x10000` in the defines;
* `test_comment_cites_the_census_and_the_not_modelled_list` - the source cites E9264,
  `cp-run-192`, the `TDL::TdlAif` RTTI name, the group object array `0x019C9558`, the
  four measured PCs, "no exception word", the fail-closed pages and "No 0x10000-wide
  window and…".

Only the affected modules were run. Suite-wide knowledge-map/research-status
registration failures caused by this new evidence file are expected and are the
owner-side registration job (add `"E9265"` to `records` in
`docs/map/sources/qemu-a6700.toml`, then `knowledge_map build` and
`render_research_status --write`); the shared map, status and
`docs/a6700-cp/README.md` evidence index are outside this change's file set.

## 7. Next boundary

1. **`0xF382E008`** (read, value `0`, PC `0x00B44894`): the AIC port page family as one
   decision - `0xF382E000`, `0xF382F000`, `0xF3858000`, `0xF40A0000`, `0xF3C80000` -
   with the `0xB4486E` / `0xB448AC` / `0xB448D4` / `0xB44904` / `0xB44942` / `0xB4496A`
   4-bit-field word map and the `+0x200 + 0x80*field` descriptor addresses from the port
   table (E9264 §8). `0xF40A0000`/`0xF3C80000` are shared with AIF group pages 3/4 and
   must be handled once [A].
2. Then the measured order behind it: `0xF3A2F804` (write `0x440`, PC `0x0054017C`) ->
   `0xF382F008` -> `0xF3A58804` -> `0xF3858008` -> `0xF40A0804` (write `0x660`) ->
   `0xF40A0008` -> `0xF3C80804` (write `0x19E`) -> `0xF3C80008` -> the `0xF34000A4/B0`,
   `0xF34000A8/B4`, `0xF341xxxx`/`0xF3820xxx` family and the diagnostic data abort
   (E9263 §3, E9264 §8) [O measured order, A for the staging].
3. Not for the next change: the sibling AIF pages `0xF3A2F000`, `0xF3A58000`; E9264
   §9.1's aliasing question must be answered before any page pair is ever modelled as
   one region [A].

## 8. Receipts

```sh
# build (serialized lock around the shared tree only) and snapshot
LOCK=$HOME/qemu-a6700-build/.build-lock
while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
# 88f875ebed83486e28025613d40c50cce23717ed9457e1fa539d26ad61c3da5d
# -> artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-88f875eb

# the three run commands are in §3 (210/211) and §4 (212)

# receipts
shasum -a 256 artifacts/a6700-boot/cp-run-210-tdlaif-window/stderr.log
# 606965e57b4f9a0c5950974ba4f86a7c793c41aeed404fca651960dc7327067a
shasum -a 256 artifacts/a6700-boot/cp-run-211-tdlaif-control/stderr.log
# e2c8a4fc7d724aab2cf0aa9c5e0fb86ca825b1b5bdf1cba49a9e5d10546a0c59
shasum -a 256 artifacts/a6700-boot/cp-run-212-tdlaif-diag/stderr.log
# e9a6d14d6d7e665b4221998934913b01132678d21b09f0af17720c7d0fd7a51a
shasum -a 256 artifacts/a6700-boot/cp-run-212-tdlaif-diag/cp-tdlaif.bin
# 768414cd5224c8713115b168aa56b3cfca499851fb3245a6dec0219db3361311
shasum -a 256 artifacts/a6700-boot/cp-run-212-tdlaif-diag/boottime.strings.txt
# feb7a12bc66b64412bdba43a1b3721d15e2cca9191dbe9f41844553a04e5c7dc
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-210-tdlaif-window/stderr.log   # 1
grep -a UNMAPPED artifacts/a6700-boot/cp-run-210-tdlaif-window/stderr.log     # 0xF382E008
grep -a UNMAPPED artifacts/a6700-boot/cp-run-211-tdlaif-control/stderr.log    # 0xF3A2E804
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-212-tdlaif-diag/stderr.log      # 64 (list full)
grep -a "0xf3a2e" artifacts/a6700-boot/cp-run-212-tdlaif-diag/stderr.log       # no line
diff artifacts/a6700-boot/cp-run-212-tdlaif-diag/boottime.strings.txt \
     artifacts/a6700-boot/cp-run-192-zpd-diag/boottime.strings.txt            # empty
diff artifacts/a6700-boot/cp-run-211-tdlaif-control/stderr.log \
     artifacts/a6700-boot/cp-run-200-camtdl-window/stderr.log
# only the interleaving of the multi-core A6700GICDBG lines differs; the
# UNMAPPED line is identical

# page end state (page-relative non-zero words) from cp-tdlaif.bin
# +0x804=0x440 +0x818=1 +0x828=1, +0x808=0; every other word 0

# focused tests
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_tdlaif \
  tests.test_a6700_cp_camtdl tests.test_a6700_cp_zpd tests.test_a6700_cp_f348 \
  tests.test_a6700_cp_aif_family tests.test_a6700_cp_run -q                  # 94 OK
```
