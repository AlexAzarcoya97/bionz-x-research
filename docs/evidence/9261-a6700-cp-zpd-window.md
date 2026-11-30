# E9261 - ILCE-6700 CP: the measured `cp-zpd-window` contract, the one ZPD page `0xF5800000`, and the `0xF34000A0` successor

Date: 2026-11-30. Offline QEMU 10.0.0 `sony-a6700-cp` only: no camera, USB, SD or host
`/dev/mem` access. Implements the proposal of
[E9260](9260-a6700-cp-f580-block.md) §7 (the census behind the stop E9258 reached at
`0xF5800818`, write 1, PC `0x00774F96`). Labels: **[O]** observed in bytes, disassembly,
machine source or a recorded guest measurement; **[I]** inference; **[A]** assumption (a
chosen value, not derived); **[U]** unknown.

**Result.** An opt-in boolean machine property `cp-zpd-window` (default off) maps **exactly
the one measured 4 KiB page `0xF5800000`** of the ZPD CamCore group as plain storage:
word-addressable, reset 0, writes read back, with one explicit exception: the `+0x904`
status/ack word reads 0 and discards writes (logged once, no storage). With the
E9228/E9245/E9257/E9258 flag set plus the new window, the fail-closed stop leaves the
`0xF580` block and becomes the write of **`0x2` to `0xF34000A0` at PC `0x0076DC24`** -
exactly the successor E9260 §8 predicted [O measured]. The control without the flag still
stops at `0xF5800818` (write 1, PC `0x00774F96`). The 20 s diagnostic's page dump of
`0xF5800000:0x1000` holds exactly `+0x818 = 1` and zero everywhere else, `+0x904` reads 0,
and all 96 `boottime` strings are byte-identical to E9258's `cp-run-181`.

## 1. Inputs and identities

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` (re-verified) |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | SHA-256 `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | SHA-256 `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c3231…` / `93309381…` (E9223 §1) |
| `cp-fw/loader_spi.bin` / `MIS.bin` | `314d372d…` / `4cd3e9bc…` (E9223 §1) |
| QEMU (this change) | `da63b1926208076d9128e32dcd36013bb5803e5c26e202d664bdfb1c421c6da4` |
| QEMU (E9258 final, without this change) | `ed3bb2c31703bb240fb923a070071570c7fade81f6d609f90065fd1d952a1e45` |
| `hw/arm/sony-a6700-cp.c` after this change | SHA-256 `24c4ee9fa2abcb114e5f89ff828fa31d9e2169962e0a64cf9bb14071e2bcfce8` |
| `tools/research/a6700_cp_run.py` after this change | SHA-256 `609a175424d7e6b8a27c59bcd45d45fc0d0919384e0a3aca5f8b7bfaeddb41b9` |
| `tests/test_a6700_cp_zpd.py` (new) | SHA-256 `8553e8411607e6ccc8e5b1a2be93f9615cdc7602d387ef5d41cfa382d9698324` |

The binary is snapshotted at
`artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-da63b192`. The build used the
serialized `install_machine.sh` + `ninja` workflow over the shared tree (the build lock
covered only those two steps); the AP machine `sony-a6700.c` was not modified. QEMU
execution itself was not serialized against other agents' QEMUs: each run below started
immediately, completed inside its timeout and left its own receipt. Every run names that
snapshot and the observer-free runner `$HOME/qemu-a6700-build/venv/bin/python -m
tools.research.a6700_cp_run` (no gdbstub, no stepping; only the fail-closed stderr line and
the final HMP `pmemsave`). No new static analysis was needed: the contract is E9260's
measured census.

## 2. The contract

`hw/arm/sony-a6700-cp.c` gains one boolean property `cp-zpd-window`, default `false` in
`instance_init`, three defines and one dedicated one-page device [O source]:

* `CP_ZPD_BASE = 0xF5800000`, `CP_ZPD_PAGE = 0x1000`,
  `CP_ZPD_ACK_OFF = 0x904`; `cp_create_zpd()` registers region `cp-zpd-window` at the
  measured base through `memory_region_init_io`, one page, `CpZpdPage` storage
  (`uint32_t r[CP_ZPD_PAGE / 4]`, zeroed at creation) [O source + A].
* **Plain storage**: whole-word and partial writes store, reads return the stored word,
  exactly like `CpRegs` with `setclr = false` [O source].
* **One explicit exception**: an access whose word address is `+0x904` reads 0 and its
  writes are discarded (nothing stored) and logged once [O source]. Reason [I] from E9260
  §4.2/§7: the only accessor `0x772690` is `v = *(base+0x904); if (v) { *(base+0x904) =
  v; dispatch(v); }`, so with plain storage a guest write would persist, be read back on
  the next poll and re-dispatch - a level-triggered storm synthesised from a word the
  hardware clears on write. 0 is also the honest value: the image has no writer for the
  word [O E9260 §9.2].
* **Nothing else**: no hardware status bit (`+0x904`, `+0x200` bit 0, `+0x204` bits 0/31,
  `+0x74`, `+0xC10` bits 0/16, `+0x7000` bit 0), no interrupt, no clock (the
  `0x5223A0(0xA2)` request stays a guest call into the existing `cp-clk` window), no
  transfer (the `ZpdAif` `+0x218..+0x244` parameter words and the `+0xC00/+0xC10` start/stop
  pair are programming only, no mover is started) [A, citing E9260 §7].
* **No second page**: only `CP_ZPD_BASE` is created. `0xF5801000` (SGC1
  `+0x1050/+0x1054/+0x10D8..+0x10F4`), `0xF5807000` (`Str` `+0x7000/+0x7010`),
  `0xF5808000..0xF580FFFF` (the [U] 32 KiB `0xFF` memset of `0x786B14`) and the whole
  `0xF5802000..0xF5806FFF` / `0xF5809000..0xF580FFFF` range stay unmapped and fail-closed
  [A]. No 0x10000-wide window.
* The contract comment cites E9260's census (one measured word, §4.1), the base
  construction bytes (`0x7731E4/0x7731E8`), the ZPD identity (RTTI
  `Camera::CamCore::{Sgc1, Str, TestPg, TestGif, ZpdAif, ZpdPre}`, `ZpdPre::setEye` /
  `ZpdAif::CalcParam`) and the not-modelled list [O source].

The runner `tools/research/a6700_cp_run.py` gains `--cp-zpd-window`, which appends
`,cp-zpd-window=on` after `cp-f348-window=on` (and before `cp-dmac-model=on`); the default
command carries no such option and stays byte-identical, and `summary.json` records
`cp_zpd_window` [O source + tests].

## 3. Runs

All three runs used the E9228/E9245/E9257/E9258 flag set `--loader-exec --pcie-ep-respond
--cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-window2 --cp-aif-family 9
--cp-f348-window --cores 4`, the same five preloads and the snapshot `da63b192` [O].

| Run | Mode | Result | PC |
| --- | --- | --- | --- |
| `cp-run-190-zpd-window` | fail-closed, `--cp-zpd-window` | exit 2, **write `0xF34000A0` val=0x2** | **`0x0076DC24`** |
| `cp-run-191-zpd-control` | fail-closed, no `--cp-zpd-window` | exit 2, **write `0xF5800818` val=0x1** | `0x00774F96` |
| `cp-run-192-zpd-diag` | `--mmio-stop off`, 20 s dump | exit 0 at the HMP quit; first unmapped `0xF34000A0` | `0x0076DC24` |

The measured stop with the page mapped is the **write of `0x2` to `0xF34000A0` at PC
`0x0076DC24`**, exactly the first successor E9260 §8 predicted; the `0xF5800818` line is
gone from `cp-run-190`'s `stderr.log` (one `UNMAPPED` line in the whole file) [O]. The
control reproduces E9258 `cp-run-180` word for word (write `0xF5800818` val 1, PC
`0x00774F96`), so the new page is inert when off [O].

Fail-closed receipt lines [O]:

```
cp-run-190  a6700-cp: UNMAPPED write addr=0xf34000a0 size=4 val=0x2 pc=0x0076dc24
cp-run-191  a6700-cp: UNMAPPED write addr=0xf5800818 size=4 val=0x1 pc=0x00774f96
```

Exact command of `cp-run-190` (control `cp-run-191` is identical with the rundir changed
and `--cp-zpd-window` removed):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-da63b192 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-190-zpd-window \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin
```

The resulting machine option string contains
`…,cp-aif-family=9,cp-f348-window=on,cp-zpd-window=on,…` [O `summary.json`].

## 4. Diagnostic (`cp-run-192`): page end state, boottime, next block

`--mmio-stop off`, `--dump-klog --dump-after 20`, one HMP `pmemsave` of
`0xF5800000:0x1000`. The run ends at the 20 s dump and the harness quit (exit 0, harness
end, not guest success); the first unmapped line is byte-identical to `cp-run-190`'s stop
[O].

**Measured end state** (`cp-zpd.bin`, 4096 B, SHA-256
`bbb1458580ae830a2c51e6896065c9586b4f2f08a0dde88bfd544162cb84e7c9`) [O]:

| Offset | Value |
| --- | --- |
| `+0x818` | `0x00000001` |
| every other word (including `+0x904`) | `0x00000000` |

One non-zero word in the whole page: the guest's own measured store of E9260 §4.1. The
`+0x904` word reads 0, consistent with E9260 §7.1 item 4, but **the measured window never
accesses `+0x904`** - the no-writer census of E9260 §9.2 means the discard rule itself is
not exercised by any recorded run; it is verified only by the source and the unit tests
below [O for the dump, U for guest reach of the exception]. No `zpd +0x904` log line was
emitted in any of the three runs [O `stderr.log`].

**First-unmapped list** (64 distinct addresses, full at 20 s) [O]. There is no
`0xF58xxxxx` line anywhere in the list; the first 12 are:

```
0xF34000A0 0xF34000AC 0xF3A2E804 0xF3A2E808 0xF3A2E818 0xF3A2E828
0xF382E008 0xF3A2F804 0xF3A2F808 0xF3A2F818 0xF3A2F828 0xF382F008
```

then `0xF3A58804…`, `0xF3858008`, `0xF40A0804…`, `0xF3C80804…`, the
`0xF34000A4/A8/B0/B4` group and the `0xF3410xxx`/`0xF3400xxx` family - i.e. E9260 §8's
predicted order with the `0xF5800818` entry removed [O]. The 64-entry list being full at
20 s means later accesses are not logged; absence from the list is therefore not proof of
absence [O machine source].

**Boottime / klog window.** All 96 `boottime` strings of `cp-run-192` are
**byte-identical** to E9258 `cp-run-181`'s (`diff` empty), so the first 87 lines through
`tsk_init end` (line 87 in both) are identical as well - stronger than the required
87-line comparison [O]. The klog ends in the same known data abort of the diagnostic
policy (`DFSR 0x00000807`, `DFAR 0x00000000`, E9224 §4); the only differences to
`cp-run-181`'s klog strings are the wall-clock ADC timeout microsecond values and stack
words, exactly as the earlier diagnostics [O].

Exact diagnostic command (`cp-run-192`):

```sh
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-da63b192 \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-192-zpd-diag \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window \
  --cores 4 --timeout 45 --no-hmp-sample --mmio-stop off \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20 --dump-mem 0xF5800000:0x1000:cp-zpd
```

## 5. Controls and limits

* The flag is the only difference between `cp-run-190` and `cp-run-191`: with it off the
  machine option string carries no `cp-zpd-window` and the run reproduces E9258
  `cp-run-180`'s stop exactly [O]. A separate window-only default-configuration run was
  not made, so "the page alone is inert without the timer IRQ" is **[I]** from the guard
  being source-identical to the other scaffold windows, not a new measurement (same limit
  as E9258 §6).
* The page is plain storage. The hardware meaning of every word, including `+0x818` and
  the whole E9260 §4.3 family census, remains **[U]**; only the guest's own writes are
  answered. No hardware-set status, interrupt, clock acknowledgement or transfer is
  modelled, so a later path polling one reads 0 and could spin [A].
* The `+0x904` discard rule is a source-level contract in this change: no recorded run
  reaches the word, so its runtime behaviour (reads 0, writes discarded, logged once) is
  covered by the source pins and not by a guest measurement [O source, U reach].
* `0xF5801000`, `0xF5807000`, `0xF5808000..0xF580FFFF` stay unmapped; E9260 §9.1
  (constructor -> class) and §9.3 (the `0xF5808000` memset) remain open and must be
  resolved before any second page is ever mapped [A].
* The diagnostic's continuation past `ADAM_BOOT` is the known data abort of the
  `--mmio-stop off` policy, not a boot success [O E9224 §4].

## 6. Files and tests

Changed: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (`cp-zpd-window` property,
`CP_ZPD_BASE`/`CP_ZPD_PAGE`/`CP_ZPD_ACK_OFF`, the `CpZpdPage` device with the `+0x904`
exception, `cp_create_zpd`, the guarded creation call, the labeled `[O]/[A]` contract
comment), `tools/research/a6700_cp_run.py` (`--cp-zpd-window`, the machine option,
`summary.json` field `cp_zpd_window`, docstring), `tests/test_a6700_cp_zpd.py` (new).

`$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_zpd
tests.test_a6700_cp_f348 tests.test_a6700_cp_aif_family tests.test_a6700_cp_run -q`:
**76 tests OK**. The new tests cover:

* `test_default_command_is_byte_identical` - no `cp-zpd-window` in the default command;
* `test_flag_appends_the_machine_option_after_the_f348_window` - the machine option ends
  `…,cp-aif-family=9,cp-f348-window=on,cp-zpd-window=on`, and `cp-f348-window` alone never
  adds the zpd page;
* `test_flag_precedes_the_dmac_model` - `,cp-zpd-window=on,cp-dmac-model=on`;
* `test_zpd_summary_field` / `test_summary_field_defaults_off` - the real `run()` against
  a stub QEMU records `cp_zpd_window` true/false and the matching machine option;
* `test_page_is_exactly_the_one_measured_base` - source pin: `CP_ZPD_BASE` is
  `0xF5800000`, the only live `0xF580xxxx` literal is that base, no `cp_create_regs` call
  names a `0xF580` address, and exactly one `cp_create_zpd(sysmem)` /
  `cp_zpd_ops` registration exists;
* `test_ack_word_exception_reads_zero_and_discards_writes` - source pin: the read returns
  0 for the `+0x904` word, the write branch returns before any `s->r[...]` store and logs
  "discarded";
* `test_window_is_default_off_behind_its_own_guard` - default false, property registered,
  the `cp_create_zpd` call behind `if (s->zpd_window)`, one page (`CP_ZPD_PAGE`), no
  `0x10000` in the defines;
* `test_comment_cites_the_census_and_the_not_modelled_list` - the source cites E9260, PC
  `0x00774F96`, the three not-modelled page ranges and "No 0x10000-wide window and no
  second page".

Suite-wide knowledge-map/research-status registration failures caused by this new evidence
file are expected and are the owner-side registration job (add `"E9261"` to `records` in
`docs/map/sources/qemu-a6700.toml`, then `knowledge_map build` and
`render_research_status --write`); the shared map and status documents are outside this
change's file set.

## 7. Next boundary

1. **`0xF34000A0`** (write `0x2`, PC `0x0076DC24`), then `0xF34000AC` (write `0x2`, PC
   `0x0076DC28`): the `FUN_0076DBFA` per-index field words `+0xA0/+0xA4/+0xA8/+0xAC/
   +0xB0/+0xB4` on the `0xF3400000` base of E9260 §6. It needs its own measured census
   before any contract - `0xF3400000` is the parent base of both the `0xF348` and the
   `0xF580` groups, so a 4 KiB window is not obviously the right shape [A].
2. Then `0xF3A2E804` (PC `0x0054017C`, the AIF port-start helper of E9260 §6) and the
   `0xF3A2F804…`, `0xF3A58804`, `0xF3858008`, `0xF40A0804`, `0xF3C80804` group, then the
   diagnostic policy's data abort with `DFAR 0` at `ADAM_BOOT` (E9224 §4).
3. Not for the next change: E9260 §9.1/§9.3 - the constructor -> class binding and the
   `0xF5808000` 32 KiB memset - must be answered before `0xF5801000`/`0xF5807000` or the
   `0xF5808000` range is ever mapped [A].

## 8. Receipts

```sh
# build (serialized lock around the shared tree only) and snapshot
LOCK=$HOME/qemu-a6700-build/.build-lock
while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
# da63b1926208076d9128e32dcd36013bb5803e5c26e202d664bdfb1c421c6da4
# -> artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-da63b192

# the three run commands are in §3 (190/191) and §4 (192)

# receipts
shasum -a 256 artifacts/a6700-boot/cp-run-190-zpd-window/stderr.log \
  # 32da23d621aee0318419ae60429ab7a939f8743f33203e01d399c46c0dd9fbce
shasum -a 256 artifacts/a6700-boot/cp-run-191-zpd-control/stderr.log \
  # a57c8314faf3547a96638e0c8a0f47c254d68a7c5ed261ae6833535f73c83471
shasum -a 256 artifacts/a6700-boot/cp-run-192-zpd-diag/stderr.log \
  # d7c09b045afad9711f741e9f0a267fb3141cbb7c157bb0e90c15297efc34e683
shasum -a 256 artifacts/a6700-boot/cp-run-192-zpd-diag/cp-zpd.bin \
  # bbb1458580ae830a2c51e6896065c9586b4f2f08a0dde88bfd544162cb84e7c9
shasum -a 256 artifacts/a6700-boot/cp-run-192-zpd-diag/boottime.strings.txt \
  # feb7a12bc66b64412bdba43a1b3721d15e2cca9191dbe9f41844553a04e5c7dc
grep -a UNMAPPED artifacts/a6700-boot/cp-run-190-zpd-window/stderr.log | wc -l   # 1
grep -a UNMAPPED artifacts/a6700-boot/cp-run-191-zpd-control/stderr.log          # 0xF5800818
grep -ac UNMAPPED artifacts/a6700-boot/cp-run-192-zpd-diag/stderr.log             # 64 (list full)
grep -aic f580 artifacts/a6700-boot/cp-run-192-zpd-diag/stderr.log                # 0
diff artifacts/a6700-boot/cp-run-192-zpd-diag/boottime.strings.txt \
     artifacts/a6700-boot/cp-run-181-f348-diag/boottime.strings.txt               # empty

# page end state (page-relative non-zero words) from cp-zpd.bin
# +0x818 = 0x00000001; every other word 0 (including +0x904)

# focused tests
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_zpd \
  tests.test_a6700_cp_f348 tests.test_a6700_cp_aif_family tests.test_a6700_cp_run -q  # OK
```
