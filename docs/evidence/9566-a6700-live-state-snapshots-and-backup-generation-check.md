# E9566 - ILCE-6700: no new Backup generation in the 2026-11-29 Setting partition; read-only `--state` snapshots of the running camera (two runs) and a first comparison with an emulator capture

- **Date:** 2026-12-06. **Scope:** sections 1-5 and 8 are offline work. Sections 6 and 7 are two owner-authorised
  camera runs over USB (Senser service mode, text reads of `/proc` and `/sys` only). No partition, SD, process-memory
  or `/dev/mem` read, and no emulator run.
- **Data policy:** every capture named here is from the owner's own body and stays under the git-ignored
  `artifacts/` tree. This record carries hashes, counts and names only. To reproduce it, capture your own camera
  ([A6700_DUMPING_GUIDE.md](../A6700_DUMPING_GUIDE.md)); no dump, log or firmware-derived file is published.
- **Related:** E9324 (the 2026-11-29 full dump), E9311 (BK4 map-A/map-B values across nine camera-origin copies),
  E9513 (the [A] map-A value of item `0x00FA006C`), E9437/E9439/E9446 (Backup items absent from map A),
  E9553 (the current AP stall in `process_power_on`), E0647 (single `/dev/mem` read caused a warm reboot on the A6400).
- **Labels:** [O] observed; [I] inference; [A] assumption; [U] undetermined.

## 1. Question

Does the 2026-11-29 live dump (E9324) contain a Backup generation that E9311 has not measured? If so, it could supply
retail map-A values for the items that the co-sim currently overlays as [A] (`0x00FA006C`, `0x00FA007B`,
`0x00FA0112`/`0x00FA00AB`, the `0x029A` group and others). No camera access is needed to answer this.

## 2. Inputs and tools [O]

| Item | Identity |
|---|---|
| New Setting partition | `artifacts/dumps/a6700-live-2026-11-29-full2/nflasha2.bin`, 20,971,520 B, SHA-256 `269092c521b292f1753bce65cb61605c53e7f25f667a737fc98a0bb7f80d2b50` (E9324 section 5.1) |
| Earlier Setting partition (E9201 capture, E9311 row 9) | `artifacts/a6700-boot/images/nflasha2.bin`, SHA-256 `af7a40a2ee41279be5a61a714c7e0a6af6583b743d484e22a55abc0e203c39ed` |
| Parser | `tools/research/cp_volume.py` (`Volume`, `Block.lookup`), SHA-256 `5ed0daf3ca98e483e9f092d7196871b912bf24fea1490ee9a5d1c0654a1ee219`, repository HEAD `76e5cd246` |
| Driver | a scratch script (not committed) that scans each image for `BK4\0` at block `+0x0C` with load word `0x04000000`, parses each chained volume with `Volume`, and prints the block header words `+0x14`/`+0x2C`, the SHA-256 of each block span and the lookup of twelve item ids |

## 3. Result

- The two images differ in 763 bytes (`cmp -l`). [O]
- Both images hold two BK4 volumes (`Backup.bak` at `0x794A00`, `Backup.bin` at `0x9D4A00`), each with block 0 (span
  `0xE4000`) and block 1 (span `0x15A000`). [O]
- New image block-0 hashes and update counters: `0x794A00` -> `df2aa6fdce5c0b85...`, `+0x2C = 0x111B`;
  `0x9D4A00` -> `23d8799c000833ce...`, `+0x2C = 0x111C`. Block 1 in both volumes: `fc9b2df79e6ae2ef...`. [O]
- These are the block hashes and counters E9311 section 4.1/4.2 lists for `emmc-full-live2.img` (block 0
  `df2aa6fd...`/`23d8799c...`, block 1 `fc9b2df7...905909`). The 2026-11-29 Setting partition therefore carries the
  same Backup generation as `emmc-full-live2.img`, which E9311 already measured. [O for the hashes; I for "same
  generation"]
- Map-A (block 0) lookups in the new image: `0x00FA006C`, `0x00FA007B`, `0x00FA0112`, `0x00FA00AB` are the all-ones
  sentinel; `0x00FA0182` is `0x4_110C4000`; `0x01250003`, `0x01250005`, `0x029A0000`, `0x029A0001`, `0x029A0010`,
  `0x029A001F` and `0x01120000` are absent. Map-B (block 1) values for `0x6C`, `0x7B`, `0x182`, `0x112`, `0xAB` equal
  E9311 (`0x8_09000000`, `0x8_09139000`, `0x8_09A08E00`, `0x8_08000500`, `0xB980`). [O]
- `cp_volume` reports `0x01250003` and `0x029A0010`/`0x029A001F` as absent in block 1 as well, while E9437/E9439
  record them as present in map B from a raw parse. This is the same tool discrepancy E9447 records for
  `0x01120000`; it is not resolved here. [O for the tool output; U for the cause]

**Verdict:** the partition dumps hold no unmeasured Backup generation. No authentic retail map-A value for the
overlaid items exists in any local flash copy. The remaining source is the running camera (the CP or AP view of the
volume in RAM), which needs a camera run. [I]

## 4. The `--state` mode of `a6700_jiritsu_dump`

The dump tool now has a `--state` mode that reads no partition. It uses the same session as the E9324 dump
(Senser service mode, the two owned helper files `/tmp/jiritsu/run.sh` and `/tmp/jiritsu/libJit.so`, nonce RAM
directory below `/tmp_wbshd`, the pre-existing-file refusal before any upload, and one stop sequence). Tool blob
SHA-256 at record time `869b302f3f3d4e27806aaa72f9db16035bf70a6c0d81da617acb8c030bbf4b42` (uncommitted working tree on
`76e5cd246`).

- **Fixed query list (`STATE_QUERIES`):** `/proc/uptime` (start and end), `/proc/interrupts` twice with a 5 s host
  wait, `/proc/version` and `/proc/cmdline`, `/proc/cpuinfo`/`stat`/`loadavg`, `/proc/modules`, `/proc/iomem`,
  `/proc/devices`/`misc`/`filesystems`, `/proc/mounts`/`partitions`/`meminfo`, `busybox dmesg` (no `-c`/`-C`), one
  `/proc/<pid>/stat` line per task, `/proc/udm` listing plus `/proc/udm/gpio` and `/proc/udm/input` (section 4.1),
  directory listings of `/sys/class`, `/sys/bus/platform/devices` and `/sys/kernel/debug` (listing only, no debugfs
  file is read), and `/proc/bus/input/devices`. Then `cmdline`, `status` and `maps` for each task with a non-zero
  vsize (at most 96), and one `/proc/<pid>/task/*/stat` line per thread of each of those processes.
- **Guard:** `validate_state_command` accepts only `busybox cat`/`ls`/`dmesg` of `/proc` and `/sys` text and refuses
  redirections, pipes, command chaining, `/dev/`, `/proc/*/mem`, `kmem`, `kmsg`, `kcore`, `pagemap`, `environ`,
  `dd`, `rm`, `mv`, `mount`, module and reboot commands. The per-pid command is built from a validated integer.
- **Not included (E0647):** no process-memory read, no `/dev/mem`, no user-space register access, no debugfs file read. Item 1
  of the plan (the Backup table in RAM) stays a separate step with its own go-ahead after this run supplies the
  process maps.
- **Provenance (E9324 gap 2):** `report.json` now records `mode`, `provenance.argv`, `provenance.tool_sha256`,
  `provenance.git_head`, `provenance.git_tool_status` and `provenance.tool_dirty` in every mode.
- **Cleanup:** `report.json` `cleanup.verified` is true only when both helper files are confirmed absent. In `--state`
  mode an unverified cleanup makes the exit code 1. There is no second stop attempt. On this body the check has never
  succeeded (section 9): expect `verified: false` and exit 1 from a run whose queries all returned `rc 0`.
- **Refusals:** without `--confirm-helper-upload` the tool exits 2 before any USB access; `--state` combined with
  `--partitions`, `--max-chunks`, `--diagnose` or `--diagnose-first` also exits 2.
- **Tests:** `python -m unittest tests.test_a6700_jiritsu_dump` (32 tests, OK; file SHA-256 at the end of the
  session `2713aead4575a1751dd461735526dbbc314239fb8eef0e44b25fb907ca1a4dd1`). No USB, no camera.

### 4.1 Where the ADC and GPIO values are (static) and the input-mode opt-in

- **No `/sys` path exists for them [O static].** The A6700 kernel symbol list (`vmlinux-kallsyms.txt`, SHA-256
  `4a479325dc7c859764c17e686256285d334c69fdedad2ec346647e51f1586710`) has no `gpiochip_add`, `gpiolib_sysfs_init`,
  `gpiolib_debugfs_init` or `iio_device_register`, so `/sys/class/gpio` and `/sys/bus/iio` cannot carry values. The
  first prepared version listed those two directories; they are replaced by the `/proc/udm` reads below.
- **GPIO: `/proc/udm/gpio`, pure read [O static].** `drivers/char/gpio-sn.c` (Sony GPL source ilce-6700-v200, SHA-256
  `ee4d0609fd8d75c9334a185b2ddf8073f72b22f20a5230a09578e6e905a619a9`) registers the UDIF proc entry `gpio`
  (`GPIO_PROC_NAME`) in the directory `udm` (`drivers/udif/proc.c` `DIR_NAME`). `gpio_read_proc` prints
  `DIR`/`RDATA`/`IEN`/`PORT`/`WDATA` of every port with `GPIO_PROBED(i)`, through the driver's own mapping. The kernel
  binary carries the strings `drivers/char/gpio-sn.c`, `gpio_read_proc` and `gpio_p0`..`gpio_p18`. [I] that the
  shipped binary matches the GPL source for this function.
- **ADC and keys: `/proc/udm/input` [O static, input.ko SHA-256 `272fb357...f372a`].** The module's UDIF proc
  struct at `.data+0x20` names `input`, read handler `.text 0x33f8`, write handler `.text 0x1d8`. The write handler
  copies at most 0x1F bytes, compares the word and stores a mode index in `.bss` (`table` 0, `get` 1, `adc` 2,
  `front` 3, then `gpio`/`vgrip`; the last two indices are read from the compare order, [I]). The read handler
  dispatches on that index (bound check `cmp w1, #5`). The format strings include `Ch%d:Port%2d %04X` (raw ADC per
  channel and port, via a synchronous message to `liro_adc`), `getkey_adc`/`getkey_gpio`/`getkey_front`, `GPIO
  act:%d data:%02x(%02x)` and the front-key fields `PwrKey1..5`, `JackAD`, `ACVBatt ...` (via a synchronous message
  to the sub-micro). The module default is mode 0 (`.bss`), so a plain read gives the `table` output only.
- **Opt-in `--state-input-modes` (needs `--state` and `--confirm-input-mode-write`):** after every read-only query it
  sends, as exact fixed commands, `echo adc|gpio|get|front >/proc/udm/input; busybox cat /proc/udm/input`, and then
  `echo table >/proc/udm/input` in a `finally`, even when a mode read fails. These are writes to a kernel print-mode
  variable, not to hardware or storage; `multi_selector_soft` and `vgrip` are not in the list. Without the opt-in the
  `--state` mode writes nothing (test `test_without_the_opt_in_nothing_is_written`).
- **Risk of the opt-in [U]:** `adc` and `front` reads send synchronous messages (to `liro_adc` and to the sub-micro)
  whose timeout is not decoded. A read that never returns blocks the worker, and the stop file would then not be
  processed, which leaves the two helper files on `nflasha6`. The mode reads therefore run last, after every other
  query and the per-process maps, with `front` as the final mode read.

## 5. State before the runs (superseded by sections 6-9)

When sections 1-4 were written the camera run had not been made. The owner's go-aheads (2026-12-06, wording in
`NEXT_SESSION.md`) each cover exactly one `--state` run **without** `--state-input-modes`. The reasons recorded for
leaving the input modes out still hold: they write to a kernel driver and trigger synchronous requests; a hung
request would block the stop file and leave both helper files on `nflasha6`, after which the tool refuses every
further run.

- The static kernel statements in section 4.1 (no gpiolib/IIO; the write handler only stores a mode index) are
  [O static] from this record only. The runs confirm one part: `/sys/class` has no `gpio` entry and `/proc/udm` has
  `gpio` and `input` (section 6).
- Whether the A6700 turns a bad `/dev/mem` read into a warm reboot like the A6400 (E0647) is [U]; no run tests it.

## 6. The authorised `--state` run, 2026-12-06 [O unless marked]

- **Authorisation:** the owner's go-ahead of 2026-12-06 (verbatim in `NEXT_SESSION.md`): one `--state` run, no
  `--state-input-modes`, no other camera access.
- **Positions reported by the owner before the run:** mode dial A, power switch on, display folded in but readable,
  lens inserted (Sony 16-50 mm f/3.5-5.6), memory card inserted.
- **Attempt 1** (`artifacts/dumps/a6700-live-2026-12-06-state/`, 15:49:49 UTC): no Sony USB device enumerated
  (`pids: []`), failure `054C:0336 did not appear`, 0 channel exchanges, nothing uploaded, exit 1. The camera was
  not contacted. The owner treated it as not consuming the go-ahead (instruction "retry"). Receipt preserved.
- **Attempt 2** (`artifacts/dumps/a6700-live-2026-12-06-state-2/`, 15:50:18 to 15:51:06 UTC): command
  `python -m tools.research.a6700_jiritsu_dump --state --confirm-helper-upload --output-dir
  artifacts/dumps/a6700-live-2026-12-06-state-2 --loader artifacts/analysis/a6700-helper/libJit.so --pmca-source
  Sony-PMCA-RE`; `report.json` provenance: tool SHA-256
  `869b302f3f3d4e27806aaa72f9db16035bf70a6c0d81da617acb8c030bbf4b42`, HEAD `76e5cd246`, tool dirty (uncommitted);
  loader SHA-256 `0891d189...6976b` (same as E9324). Enumeration `0E76`, entry and service authentication OK,
  worker ready, 1350 channel exchanges, every query `rc 0`, no query error, `failure` null. MemFree 25,244 kB.
  `/proc/uptime` 6625.32 -> 6660.48 s (monotonic). Exit code 1 because cleanup is unverified.
- **Cleanup:** the stop file was written (last exchanges: SET_FILE_PATH + SET_FILE2 of `stop`, status 0); the
  following existence check raised `GenericUsbException()`, so `run_sh_absent`/`loader_absent` were not set and
  `cleanup.verified` is false. This repeats the E9324 behaviour. Whether the helper files are gone is [U]; no
  second stop or check was made (go-ahead covers one run).
- **Tool defect found in the run:** `user_pids` read field 22 (starttime) instead of field 23 (vsize), so every
  task counted as a user process and the 96-pid cap was spent on kernel threads (pids 4..169). The app processes
  (`bootin.elf` 520, `im.elf` 534 with 202 threads, `bsa_server` 934 and others) have **no** `maps`, `status` or
  task list in this receipt. Fixed after the run (`rest[19]`, test uses real stat lines from this receipt); applied
  to the saved `proc_stat.txt` it selects 9 user processes. Fixed tool SHA-256 `ea37df1d65720a6795c779dfe106ccbcef3e98df35c18967ed45511ef0ddb21d`.
- **Captured:** `version` (Linux 4.9.337-scel+, build 2025-05-24) with the full kernel command line, `cpuinfo`,
  56 modules, `iomem`, `devices`, `mounts`, `dmesg` (2157 lines; the ring holds several boot sequences),
  `interrupts` twice (114 IRQ lines, 14 lines differ between the reads), `proc_stat`, `/proc/udm` listing (35
  entries), `udm_gpio`, `udm_input`, `sys_class`, `sys_platform`, `debugfs_list`, 211 files in `state/`.
- **Key table in use [O]:** `/proc/udm/input` (mode `table`) shows the live `input.ko` configuration: ADC unit 0
  port 0 with the five bands `0/5b` key `1ac`, `5c/111` key `3`, `112/1b7` key `15`, `1b8/257` key `30`,
  `258/304` key `1af`, and one GPIO entry port `0x11` (17) pin 18, active low, key `66`; the FRONT and VGRIP
  sections are empty. This is the 6-record map-A table of E9448, not the 42-record map-B table. [I] The running
  AP `input.ko` uses map A (block 0) as stored on flash, so the map-B key table is not what this body runs in
  this state; whether normal (non-service) operation differs is [U].
- **GPIO [O]:** `/proc/udm/gpio` returned register lines for the probed ports (for example port 0 `RDATA
  0x00000053`, port 3 `RDATA 0x00003d3d`, port 5 `RDATA 0x00000090`).
- **Not answered by this run:** whether the camera showed the shooting UI in service mode (the owner's view of the
  display is needed); the per-process maps needed for the item-1 Backup read (needs a second run with the fixed
  tool and a new go-ahead).

## 7. Second authorised `--state` run (attempt 3), 2026-12-06 [O unless marked]

- **Authorisation:** second owner go-ahead of 2026-12-06 (English rendering in `NEXT_SESSION.md`); the owner
  reported that the display showed the playback gallery with one photo during attempt 2, and confirmed the power
  cycle before this run. Positions as in section 6.
- **Run:** `artifacts/dumps/a6700-live-2026-12-06-state-3/`, 15:55:14 to 15:55:37 UTC, same command with
  `--output-dir artifacts/dumps/a6700-live-2026-12-06-state-3`; tool SHA-256 (from `report.json`)
  `ea37df1d65720a6795c779dfe106ccbcef3e98df35c18967ed45511ef0ddb21d` (fixed `user_pids`, uncommitted on `76e5cd246`);
  loader `0891d189...6976b`. Entry and service authentication OK, worker ready, 259 exchanges, every query `rc 0`,
  `failure` null. `/proc/uptime` 39.60 -> 50.66 s (fresh boot). Exit 1: the cleanup existence check again raised
  `GenericUsbException()` after the stop file was written; `cleanup.verified` false.
- **Helper files of earlier runs:** the tool's pre-upload check (`Pre-existing ...; refusing to overwrite`) passed
  in attempt 2 and in attempt 3, so `/tmp/jiritsu/run.sh` and `/tmp/jiritsu/libJit.so` were absent at the start of
  both. This answers F03 for the 2026-11-29 run and shows that the attempt-2 stop removed its files. [O for the
  check passing; I that the worker's stop branch removed them, since the files were gone after the power cycle and
  nothing else writes or removes them]. The attempt-3 files are unverified until the next run's pre-check.
- **User processes (9):** `init2` 1, `bootin.elf` 520, `ash` 530, `im.elf` 534, `bsa_server` 935, `sshd` 963,
  `wpa_supplicant` 979, `busybox` 1013 (the worker), `dhcpcd` 1176. `im.elf` has 204 thread lines in
  `pid_534_tasks.txt` and 1096 lines in `pid_534.txt` (cmdline, status, maps).
- **`im.elf` maps 25 `/dev/mem` ranges [O]**, for example offsets `0x410008000` (0x19000), `0x410268000` (0x7C000),
  `0x410524000` (0x54C000), `0x410A70000`, `0x410DB0000`, `0x437216000`, `0x438FB4000`, `0x4FCA28000`,
  `0x4FCAA8000`, `0x405778000`, and device pages `0xF3400000`, `0xF3090000` (0x20000), `0xF13B8000`, `0xF340F000`,
  `0xFFFFB000`. Several lie inside the `memrsv`/`wbimem` ranges of the kernel command line. Which of them, if any,
  holds the CP backup volume (CP PA `0x04000000`) is [U]. Reading these through `/proc/534/mem` would go through
  the `/dev/mem` mapping (device or uncached memory), so it is not the "safer than `/dev/mem`" path assumed in the
  plan for item 1; that step needs its own analysis and go-ahead.
- **Key table:** `/proc/udm/input` output is identical to attempt 2 (map-A table, section 6).
- **Service-mode state:** the owner saw the playback gallery, not the shooting screen, during attempt 2. [I] The
  data describe a booted application in playback, not the record screen.

## 8. First comparison with an emulator capture (offline, 2026-12-06)

- **Tool:** `python -m tools.research.a6700_state_compare` (new; SHA-256
  `f4f504b907800add62556fe05819a90f012a1caa58146af9b94eb733b100ba7d`; tests `tests.test_a6700_state_compare`, 5 tests,
  OK, constructed text only). It parses a `state/` directory and optional emulator `/proc` text and writes a Markdown
  work list. It reads no camera and starts no emulator.
- **Command:** `python -m tools.research.a6700_state_compare --live-state
  artifacts/dumps/a6700-live-2026-12-06-state-3/state --sim-interrupts
  artifacts/a6700-boot/analysis/run-live-image-1/cmd_INT3.txt --out
  artifacts/a6700-boot/analysis/notes/e9566/state3-vs-sim.md` (output git-ignored).
- **Inputs [O]:** camera `interrupts_1.txt` SHA-256 `8f2980b7...a9de70` and `interrupts_2.txt` `931ebe80...ab7d53`
  (5.1 s apart, uptime 39.6 to 50.7 s). Emulator: `/proc/interrupts` typed on the serial console of the existing run
  `run-live-image-1` (2026-11-29, uptime 52.8 s, SHA-256 `d017e47b...2d32da`). **That run is an AP-only QEMU 10.0.0
  boot without a CP process and predates the co-sim, the SD slot, the USB model and `ldec`.** No newer run on this
  host holds a `/proc/interrupts` text; no run was started for this record. Every row below is therefore a lead to
  re-check against the current binary, not a defect of it.
- **Result [O for the counts, I for the reading]:** 107 interrupt lines on the camera, 97 in the capture, 96 shared.
  - Fire on both: `arch_timer` 27, `liro-54`, `liro-69`, `330d-1_7` 152, `emmc0` 208, `hwtimer0` 232, `liro-264`.
  - Fire on the camera, registered but silent in the capture: `liro-32`, `-34`, `-41`, `-42`, `-70`;
    `pcie_ep_int_hi`/`_lo` 91/92 (60 and 81 per second); the shared PCIe/DMAC line 198 (276 per second);
    `vbus1` 99, `Beets` 103, `330d-0_1` 113, `330d-1_0` 145, `ldec` 224, `hwtimer1` 233, `hwtimer3` 235.
    The PCIe lines are expected to be silent without a CP.
  - Fire on the camera, not registered in the capture: `mmc2` 210 (114 per second), `mmc0` 212, `dwc3` 216,
    `f1012000.i2c0` 248, `uart-pl011` 253 (the capture has its `uart-pl011` on 250). Registered on the camera but
    idle there and absent from the capture: five `pl022` lines 225-229 and `f1013000.i2c1` 249.
  - **Fires only in the capture: `liro-265`, with exactly the count of `liro-264` (4,767 each); the camera has
    `liro-264` at 100 per second and `liro-265` at 0.** [I] The emulator raised both lines of a pair where the camera
    raises one. This is the only row where the emulator does something the camera does not. 264/265 are the two
    PBL-ADC channels of the machine's `adc-complete` model, which raises a channel's line whenever the guest starts
    that channel; so in the capture the guest started channel 1 as often as channel 0, and on the camera channel 1
    never completed in the first 50 s. The camera's key table uses ADC unit 0 only (section 6), which fits. [I]
  - **Trigger type differs on three lines: `liro-69`, `liro-70` and `alg_boot` 105 are `Edge` on the camera and
    `Level` in the capture.** The other 93 shared lines agree. Whether the type comes from the device tree in use
    or is set at run time is [U].
- **Not compared:** modules, mounts and thread names. The camera side is parsed (53 modules, 26 mounts, 152 distinct
  thread names in the nine user processes); no complete emulator text for them exists on this host (the one
  `/proc/modules` capture found is cut after 15 lines). The next emulator run that is made for another question
  should type the same `/proc` reads on its console so that the comparison is like for like; do not make a run for
  this alone.
- **Limits:** the camera was in the playback gallery with a lens and a card, 40 to 51 s after power-on, in Senser
  service mode with the worker running; the capture is an AP-only boot at its own stage. Differences in counts alone
  mean nothing; only "fires or not", the trigger type and the 264/265 pair are used above.

## 9. Cleanup check: what is and is not established

- In all three runs that reached the stop sequence (2026-11-29 E9324, attempt 2, attempt 3) the stop file was written
  with status 0 and the first existence check afterwards raised `GenericUsbException()` about five seconds later. [O]
  The cause is [U]; the camera enumerated as `054C:0E76` again after each run, so it leaves service mode at that
  point. [I]
- The tool therefore cannot confirm its own cleanup on this body. What confirms it is the **next** run's pre-upload
  check, which refuses to continue if either helper file exists. That check passed at the start of attempt 2 (files
  of 2026-11-29 gone) and of attempt 3 (files of attempt 2 gone). [O]
- **Open:** the helper files of attempt 3 are unconfirmed until a further run. [U]
- Rule (map hazard H27): power-cycle before every run, one launch per boot, and treat a run as cleaned up only once
  the following run's pre-check has passed.

## 10. Next boundary

1. Offline: check the 264/265 pair and the `liro-69`/`-70` trigger type in the current machine source and in the
   current co-sim binary's console (when a run is made anyway).
2. Offline: link the map-A key table (section 6) to the emulator's key overlays (map claim C9128).
3. Camera, each with its own owner go-ahead and a power cycle: `--state-input-modes` only after the condition in
   section 4.1 is met; the Backup read only after a static analysis names the range (section 7).
