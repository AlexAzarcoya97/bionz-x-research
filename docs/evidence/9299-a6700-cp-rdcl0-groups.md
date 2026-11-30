# E9299 - ILCE-6700 CP: the counted `cp-rdcl0-groups=N` family (RdcL0 CAM0/CAM1, pages B and B+0x2000) and the measured stop move to `write 0xF3820158`

Date: 2026-11-30. Simulator only: QEMU `sony-a6700-cp` on the measured `cpapp-b.bin`.
No camera, USB, SD, host `/dev/mem`, service-mode or firmware-write access. Labels:
**[O]** observed (a recorded guest stop, a receipt, a source line or a test result);
**[I]** inference from [O]; **[A]** assumption or chosen model rule; **[U]** unknown.

**Result in one paragraph.** The census contract of [E9291](9291-a6700-cp-f341-block.md) §8
is implemented as the counted family `cp-rdcl0-groups=N` (`N` in `0..2`). Group `i` maps
exactly two 4 KiB plain-storage pages, `B` and `B+0x2000`, at `B = 0xF3410000` (CAM0) and
`B = 0xF3510000` (CAM1). `B+0x1000` is never created by this family. The default (`N = 0`)
command has no new option, and its fail-closed stop is unchanged. With the E9281 §12 flag
set and `N = 1` the fail-closed stop moves from `write 0xF3410158 = 0x1` (PC `0x0076CA86`)
to **`write 0xF3820158 = 0x1` at PC `0x0076C0EC`**, exactly the E9291 §9 prediction [O].
`N = 2` gives the same first stop and a byte-identical stderr [O]: the CAM1 group comes
later in the construction order than the F382 stop. With `N = 1` but without
`--cp-aif-window`, the stop is `read 0xF3411008` (PC `0x00B44894`): page `B+0x1000` stays
fail-closed [O]. Nothing here is a hardware claim [U].

## 1. Contract (E9291 §8, as implemented)

### 1.1 Identity correction [O]

The block at `0xF3410000` is the `Camera::CamCore::RdcL0` group (vtable `0xD34104`,
typeinfo `0xD34128`, name `N6Camera7CamCore5RdcL0E`; E9291 §2.1). It corrects the "AIF
control block" label of E9237 §6 and E9262 §2. The CAM1 copy `0xF3510000` is built by the
same store on the second CamCore container (E9291 §2.1). The class identity and the
construction are E9291's; this record adds no new identity claim.

### 1.2 Machine (`emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`)

| Change | Effect |
| --- | --- |
| `CP_RDCL0_GROUPS 2`, `CP_RDCL0_PAGE 0x1000`, `CP_RDCL0_SUB_OFFSET 0x2000`, `cp_rdcl0_group_bases[2] = {0xF3410000, 0xF3510000}` | The two measured group bases (E9291 §2, §4.1); the identity correction is cited in the comment |
| `uint32_t rdcl0_groups` (struct), `instance_init` default `0` | Off by default |
| visitor pair `cp_get_rdcl0_groups` / `cp_set_rdcl0_groups`, `n > 2` refused with `cp-rdcl0-groups must be 0..2` | Same shape as `cp-tdlaif-ports` and `cp-camtdl-ports` |
| `object_class_property_add(oc, "cp-rdcl0-groups", "uint32", …)` with description | Counted property, not a boolean |
| realize loop, after the `cp-camtdl-ports` loop: for `i < rdcl0_groups`, `cp_create_regs(sysmem, "cp-rdcl0-group<i>", B, 0x1000, false)` and `cp_create_regs(sysmem, "cp-rdcl0-group<i>-sub", B + 0x2000, 0x1000, false)` | Exactly two plain 4 KiB regions per group; reset 0, writes read back, no exception word, no status, clock, interrupt or transfer |

No alias is created: the RdcL0 pages are not AIF/AIC pairs (E9291 §8.3). `B+0x1000` is
created only by `cp-aif-window` (`0xF3411000`) and `cp-aif-window2` (`0xF3511000`), as
before.

### 1.3 Runner (`tools/research/a6700_cp_run.py`)

* `--cp-rdcl0-groups N` (`int`, default `0`, `0..2`), refused in `build_cmd` with
  `--cp-rdcl0-groups must be 0..2, not N`.
* Emitted as `,cp-rdcl0-groups=N` **only when `N > 0`**, after `cp-camtdl-ports` and before
  `cp-dmac-model`; the default command stays byte-identical.
* `summary.json` records `cp_rdcl0_groups` in every run.

## 2. Build and snapshot

One shell invocation under the shared build lock (`$HOME/qemu-a6700-build/.build-lock`,
absent before and after; no other build was running):

```sh
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
```

Exit 0; `[5/9] Compiling C object … hw_arm_sony-a6700-cp.c.o` with no warning.
Snapshot: `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520`, SHA-256
`226a2520c8f78dfb1d9dc206b1678d217a29d25f9a6b2ea60ad6510e1983b9b1`. The binary contains the
string `cp-rdcl0-groups` [O].

**Caveat [O]:** `install_machine.sh` copies the working-tree machine sources. At build
time the working tree also held an uncommitted edit of `emulators/qemu-a6700/hw/arm/sony-a6700.c`
made by another agent, which this change does not own. That edit is in this binary. This
record's runs therefore measure the AP-side file as it was in the working tree at build
time, not a committed state; the CP-side claims depend only on `sony-a6700-cp.c`.

## 3. Runs

Flag set (the E9281 §12 max-window set, without the dump options):

```
--loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window
--cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window
--cp-zpd-window --cp-camtdl-window --cp-tdlaif-ports 3 --cp-camtdl-ports 5
[--cp-rdcl0-groups N] --backup …Backup-mapB.bin
--preload 0x9a08e00=DmmCfg.bin --preload 0xfe040050=rec-table.bin
--preload 0xfe048800=bksb.bin --preload 0xfe049000=loader_spi.bin
--preload 0xfe080000=MIS.bin --cores 4 --timeout 40 --no-hmp-sample
```

`QBIN` named the snapshot above. Runs 00..02 were started in parallel; each wrote its own
receipt.

| Run (under `artifacts/a6700-boot/analysis/`) | Option | Exit | Verdict and stop | `UNMAPPED` lines |
| --- | --- | ---: | --- | ---: |
| `run-rdcl0-00-control` | none (`N = 0`) | 2 (boundary) | `write 0xf3410158 size=4 val=0x1 pc=0x0076ca86` | 1 |
| `run-rdcl0-01-n1` | `--cp-rdcl0-groups 1` | 2 (boundary) | **`write 0xf3820158 size=4 val=0x1 pc=0x0076c0ec`** | 1 |
| `run-rdcl0-02-n2` | `--cp-rdcl0-groups 2` | 2 (boundary) | `write 0xf3820158 size=4 val=0x1 pc=0x0076c0ec` | 1 |
| `run-rdcl0-03-n1-no-aif-window` | `--cp-rdcl0-groups 1`, `--cp-aif-window` **removed** | 2 (boundary) | `read 0xf3411008 size=4 val=0x0 pc=0x00b44894` | 1 |

Verbatim stop lines [O]:

```
a6700-cp: UNMAPPED write addr=0xf3410158 size=4 val=0x1 pc=0x0076ca86     (00)
a6700-cp: UNMAPPED write addr=0xf3820158 size=4 val=0x1 pc=0x0076c0ec     (01, 02)
a6700-cp: UNMAPPED read addr=0xf3411008 size=4 val=0x0 pc=0x00b44894      (03)
```

The control's stop equals the E9281 §12 receipts (`cp-run-250`, `cp-run-251`) for the same
flag set and `N = 0`. Runs 01 and 02 have byte-identical stderr (`1e816d41…`), as predicted
for the CAM1 group, which is not reached before the F382 stop [O]. Run 03 shows that page
`B+0x1000` is not mapped by this family: with `cp-aif-window` off, the fail-closed stop is
the AIF port read at `0xF3411008` [O].

Expectation check: E9291 §9 predicted `write 0xF3820158 = 0x1` at PC `0x0076C0EC` with
`N >= 1`. **Observed: the same.** No deviation.

### 3.1 Receipts

| File | SHA-256 |
| --- | --- |
| `run-rdcl0-00-control/stderr.log` | `8334280e9ff978d829918a68aec5b7221c43573f993b4ad291959400d3351f2e` |
| `run-rdcl0-00-control/summary.json` | `1ab2ddd9ffaac97d3956c23a95093395c005e7e687e3699f45f2455579edfcd7` |
| `run-rdcl0-01-n1/stderr.log` | `1e816d41f268b9598c3e9913d22ba3197cd76a9142ffa9d1444686d7c1294ada` |
| `run-rdcl0-01-n1/summary.json` | `3a09c3be5e47957686dee8894549d84d5b979fc459f6ec060a164b8168e61818` |
| `run-rdcl0-02-n2/stderr.log` | `1e816d41f268b9598c3e9913d22ba3197cd76a9142ffa9d1444686d7c1294ada` |
| `run-rdcl0-02-n2/summary.json` | `b48e49a2054a0cb17c61d11fec0825eee2331b54ace7d7910560b754cda9bd4f` |
| `run-rdcl0-03-n1-no-aif-window/stderr.log` | `705e06feff1bcffbca67f4881b07a9ffc91d280d439654e371a505460e8211a1` |
| `run-rdcl0-03-n1-no-aif-window/summary.json` | `d81cbe0cf3d15b23683fce7aabd22cf7f3a7b01523dcaa39da07bba3bd55f026` |

Checks [O]: the control `summary.json` contains no `cp-rdcl0` substring; run 01's option
string ends `…cp-camtdl-ports=5,cp-rdcl0-groups=1,cp-preload=…`; `cp_rdcl0_groups` is
`0`, `1`, `2` in runs 00, 01, 02; run 03 has `cp-aif-window2=on` and no `cp-aif-window=on`.

## 4. Tests

New module `tests/test_a6700_cp_rdcl0_groups.py` (13 tests): default command has no option
and equals `N = 0`; `,cp-rdcl0-groups=N` for `N` in `1..2`; position after
`cp-camtdl-ports` and before `cp-dmac-model`; refusal of `-1`, `3`, `9`; CLI refusal of
`3` and `-1`; `cp_rdcl0_groups` in the summary; source pins for the two bases in order,
the count and sub-offset defines, exactly two creations in the counted loop with no
`B+0x1000`, the guard, the `uint32` property (not a boolean), and the runner's range and
emission.

Focused run (from the repository root, `$HOME/qemu-a6700-build/venv/bin/python -m unittest`):

```
tests.test_a6700_cp_rdcl0_groups tests.test_a6700_cp_tdlaif_ports
tests.test_a6700_cp_camtdl tests.test_a6700_cp_camtdl0_port
tests.test_a6700_cp_tdlaif tests.test_a6700_cp_alias tests.test_a6700_cp_run   -q
→ Ran 123 tests, OK
```

The `usage:` text in the output is the expected stderr of `test_a6700_cp_run`'s negative
`--mmio-stop maybe` case. The full suite was not run (task scope).

## 5. Limits

* **Guest semantics [U].** The stop moves; nothing here shows what the RdcL0 words mean.
  The kick `B+0x2004`, the RMW reads `B+0xA0/B+0xAC` and the values of §4.6 of E9291 are
  stored as written, not modelled.
* **Plain storage only.** No status, ack, clock, interrupt or transfer; a hardware-set bit
  that plain storage would miss is [U] (E9291 §6).
* **Measured extent.** Pages `B` and `B+0x2000` are the measured ones. Pages `B+0x3000..`
  (E9291 §5.1, pages 3..6) stay unmapped and fail closed; no run here reached them.
* **Not dumped.** The runs took no dumps, so the page contents after the stop were not
  compared and the boottime file was not checked.
* **Model build caveat.** See §2: the binary includes an uncommitted AP-side edit from
  another agent.

## 6. Next boundary

`write 0xF3820158 = 0x1` at PC `0x0076C0EC` is the next fail-closed stop with
`cp-rdcl0-groups >= 1` and the §3 flag set [O]. Per E9291 §9, the next census is the
`0xF3820000` family (entries 12..26 of `cp-run-251`): the vtable of `FUN_0076D188`
(idx 3..6) and of `FUN_0076C0B2`, the source of `0xF382C014`, whether `0xF3823000` is its
own page, and the port page `0xF3822000`. That census is not started here, and
`0xF3820000` is not mapped.

## 7. Commands

```sh
export QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-226a2520
P=$HOME/qemu-a6700-build/venv/bin/python
# common flags as §3 (shell array COMMON); rdcl0 N = 1 shown
$P -m tools.research.a6700_cp_run artifacts/a6700-boot/analysis/run-rdcl0-01-n1 \
  "${COMMON[@]}" --cp-rdcl0-groups 1 --cores 4 --timeout 40 --no-hmp-sample
# 2; verdict exited; stop write addr=0xf3820158 size=4 pc=0x0076c0ec
$P -m unittest tests.test_a6700_cp_rdcl0_groups -q
shasum -a 256 emulators/qemu-a6700/hw/arm/sony-a6700-cp.c tools/research/a6700_cp_run.py
```
