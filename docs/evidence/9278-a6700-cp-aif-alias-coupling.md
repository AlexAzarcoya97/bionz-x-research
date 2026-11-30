# E9278 - ILCE-6700: coupling the aliased AIF and CAMTDL0 port views

Date: 2026-11-30. Simulator only: QEMU `sony-a6700-cp` on the measured `cpapp-b.bin`.
No camera, USB, SD, host `/dev/mem`, service mode or firmware write. Labels: **[O]**
observed (instruction, data word, census or a recorded guest measurement); **[I]**
inference from [O]; **[A]** assumption or chosen model rule; **[U]** unknown.

**Result in one paragraph.** E9272 showed that the AIF page `0xF3A2E000` and the CAMTDL0
AIC port page `0xF382E000` are one register file behind two apertures ([I]). Until now the
model mapped them as two independent plain-storage regions (`cp-tdlaif-window` and
`cp-camtdl-ports=N`). This record couples them: with both enabled there is exactly one
4 KiB storage, reached at both addresses through a QEMU alias with offset 0; with only one
enabled, that view is mapped as before. Run 230 (the fail-closed CP set with both flags)
stops where E9269 predicted (`write 0xF3A2F804`, PC `0x0054017C`). Run 231 (diagnostic)
produced two byte-identical page dumps in which the guest's own writes appear in both views,
in both directions. This is observational evidence for the **coupled model only**; the alias
is still **[I]** and is not hardware-proven.

## 1. The finding (E9272, carried forward)

Source: [E9272](9272-a6700-ghidra-crosscheck.md) §2.3 (the port table `sec` field and the
AIF dump `FUN_007654E4`), with [E9264](9264-a6700-cp-f3a2e800-block.md) and
[E9268](9268-a6700-cp-camtdl0-port-family.md).

* **[O]** The port table entry `0x010E3A3C` (CAMTDL0 R0, port `0x18`) has `base = 0xF382E000`
  and `sec = 0xF382E200`. Its three CAMTDL0 siblings share `base` and have `sec` at
  `+0x280/+0x300/+0x380`. The AIF dump reads the same `+0x200 + 0x80*i` descriptor words at
  `0xF3A2E200/280/300/380` (`CAMTDL0 AifR0/R1/W0/W1`).
* **[O]** The two views differ by exactly `0x200000` for the three CAMTDL groups
  (`0xF3A2E000 - 0xF382E000`, `0xF3A2F000 - 0xF382F000`, `0xF3A58000 - 0xF3858000`), and by
  `0` for the two TDL groups (`0xF40A0000`, `0xF3C80000`: the AIF page is the port base page).
* **[I]** One 4 KiB layout reached through two apertures, with the `sec` field naming the AIF
  descriptor of the same port, is far more consistent with a hardware alias than with two
  register files of identical layout.
* **[U]** No instruction, table or string says the two decode to one register file, and no
  measured run reads both views of one word before this record.

## 2. Implementation

File: `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (owned by this round).

| Change | Effect |
| --- | --- |
| `cp_create_regs()` returns `MemoryRegion *` (`&s->mr`). Existing callers ignore it. | Lets the AIF page keep its one storage pointer. No other behaviour. |
| New `cp_alias_regs(sysmem, name, base, orig, size)`: `memory_region_init_alias(alias, NULL, name, orig, 0, size)` plus `memory_region_add_subregion_overlap(sysmem, base, alias, 1)`. It allocates no words and no ops table. | The second view is a QEMU alias that forwards every access to the one `CpRegs` storage. |
| `tdlaif_mr = cp_create_regs(... "cp-tdlaif-window", CP_TDLAIF_BASE ...)` when `cp-tdlaif-window=on`; `NULL` otherwise. | One storage for the AIF page, as before. |
| In the `cp-camtdl-ports` loop, `i == 0 && tdlaif_mr`: `cp_alias_regs(... "cp-camtdl-ports0-alias", cp_camtdl_ports_bases[0], tdlaif_mr, CP_TDLAIF_PAGE)` and `continue`. | Port page 0 `0xF382E000` becomes an alias of the AIF storage. It is never a second storage. |
| Comments in the three windows updated: the old "no aliasing claim" and "mapped once, not through an alias" sentences now name E9272 [I] and the both-on condition. | Documentation matches the code. |

**Coupling rule ([A] model, [I] hardware).** The only coupled pair is
`0xF3A2E000` (AIF, `cp-tdlaif-window`) and `0xF382E000` (port page 0, `cp-camtdl-ports>=1`),
the pair E9272 §2.3 names. The other combinations are unchanged:

| Flags | Storage | Mapped at |
| --- | --- | --- |
| neither | none | none |
| `cp-tdlaif-window` only | one storage (`cp-tdlaif-window`) | `0xF3A2E000` |
| `cp-camtdl-ports>=1` only | one storage per page (`cp-camtdl-ports0`, ...) | `0xF382E000` (and the others) |
| both | **one storage** (`cp-tdlaif-window`) | `0xF3A2E000` and, through an alias, `0xF382E000` |

**Why an alias.** A QEMU `MemoryRegion` has exactly one container, so one storage at two
addresses is only expressible as an alias region. The alias allocates no words and has no
ops of its own; `info mtree` shows it as a second window onto `cp-tdlaif-window`.

**What is not coupled.** The CAMTDL1/CAMTDL2 pairs (`0xF3A2F000`/`0xF382F000`,
`0xF3A58000`/`0xF3858000`) are 2 MiB-aperture pairs (`+0x200000`), but neither AIF page is
mapped by any flag, so there is nothing to couple yet. The TDL pairs (`0xF40A0000`,
`0xF3C80000`) coincide at offset 0 and have no separate AIF window. Unchanged: the AP
machine, `a6700_run.py`, `a6700_link_harness.py`, the other windows.

## 3. Tests

File: `tests/test_a6700_cp_alias.py` (new, 12 tests). Source pins and runner option checks;
behaviour is shown by run 231, not by a unit test (a unit test would need a running guest).

* `cp_create_regs` returns the one storage (exactly one `memory_region_init_io`, one
  `g_new0(uint32_t`); `cp_alias_regs` creates no storage and no ops.
* The AIF page is created once, through `tdlaif_mr`.
* Port page 0 is aliased only under `i == 0 && tdlaif_mr`, and the `continue` precedes the
  independent creation.
* The alias follows its storage in source order; exactly one `cp_alias_regs(sysmem,` call
  site; three `memory_region_init_alias(` constructors in total (the new one plus the
  pre-existing `cp.pcie-ep-alias` and `cp.dram-alias`).
* No `0x200000` literal is introduced for the pair.
* Option emission: the default is unchanged; both flags emit `,cp-tdlaif-window=on,cp-camtdl-ports=1`
  in order; each flag alone emits only its own option.

Run: `$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_alias
tests.test_a6700_cp_run tests.test_a6700_cp_tdlaif tests.test_a6700_cp_camtdl0_port` →
**Ran 82 tests, OK** (38.97 s). The `usage:` text in the output is the expected stderr of
`test_a6700_cp_run`'s negative `--mmio-stop maybe` case (line 213).

The full suite was not run (task scope).

## 4. Build and snapshot

Under the build lock, one shell invocation:

```sh
LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK" 2>/dev/null; do sleep 10; done
trap 'rmdir "$LOCK"' EXIT
sh emulators/qemu-a6700/install_machine.sh "$HOME/qemu-a6700-build/qemu-10.0.0"
ninja -C "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64
```

Result: exit 0; `[4/8] Compiling C object ... hw_arm_sony-a6700-cp.c.o` with no warning.

| Artifact | SHA-256 |
| --- | --- |
| QEMU snapshot `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-76b2c756` | `76b2c7566e2585263fa02f14921588652ece0428f24db06b03a4a33d028c67b6` |
| previous snapshot (E9269, not used here) `qemu-system-aarch64-4005965d` | `4005965dafb4dce0ddea64a75331d3bda44e50b476b5559289e60d89bb37f4aa` (E9269) |
| `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c` (working tree) | `3a3d291e5d320f7481882ac254f6fcc1ee47651c8ae45cfca1b7387009431208` |
| `tests/test_a6700_cp_alias.py` | `762c4cfd3b5a3a80cf8b763b50d41ee72d8e5233fa811054702ca4b88bdaa9d2` |

The snapshot binary contains the string `cp-camtdl-ports0-alias` [O].

## 5. Runs

The flag set is the E9269 CP set (`--loader-exec --pcie-ep-respond --cp-timer-irq
--cp-dma-window --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window
--cp-zpd-window --cp-camtdl-window --cp-tdlaif-window --cp-camtdl-ports 1 --cores 4
--no-hmp-sample`) with the E9269 backup and five preloads. The image is `cpapp-b.bin`,
`image_sha256 61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559`. Both runs used `QBIN=…/qemu-system-aarch64-76b2c756`.

Before the two runs, one failed attempt, recorded for completeness: the first launch passed
the unquoted flag variable as one argument and zsh did not split it, so argparse exited 2
before `rundir.mkdir`. No run directory was created and QEMU never started. Both runs were
then repeated with `${=FLAGS}`.

| Run | Mode | Exit | Stop (summary) | UNMAPPED lines | Notes |
| --- | --- | --- | --- | --- | --- |
| `cp-run-230-alias-couple` | fail-closed, `--timeout 40 --no-hmp-sample` | **2** (boundary) | write `0xF3A2F804` val `0x440`, PC **`0x0054017C`** | 1 (`0xf3a2f804`) | Expected next stop, unchanged from E9269. No `0xf382e`/`0xf3a2e` line. |
| `cp-run-231-alias-diag` | `--mmio-stop off --timeout 45 --dump-klog --dump-after 20` + two `--dump-mem` | **0** | first stop `0xF3A2F804` (recorded), run continues | 64 (list full, see §8) | Dumps `alias-aif-view.bin` (`0xF3A2E000:0x1000`) and `alias-port-view.bin` (`0xF382E000:0x1000`). |

Exit 2 in run 230 is the runner's boundary exit for the first unmapped write, as in E9269
`cp-run-223`; it is not a crash. The stop and PC are the predicted ones.

## 6. Dump evidence (run 231)

| Dump | Bytes | SHA-256 |
| --- | ---: | --- |
| `alias-aif-view.bin` (`0xF3A2E000:0x1000`) | 4096 | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |
| `alias-port-view.bin` (`0xF382E000:0x1000`) | 4096 | `4238d9edecff113eeabff7bf2b0c9a239663a21d57e704bd2bd5630ed355fba8` |

`cmp` reports the two files identical [O]. Non-zero words of the AIF dump: `+0x008 = 0x1111`,
`+0x804 = 0x440`, `+0x818 = 0x1`, `+0x828 = 0x1`; the port dump has the same four words [O].

Direction, per word [O]:

* **Port view to AIF view.** `+0x008 = 0x1111` is the composed CAMTDL0 `+0x08` word of the
  guest's port registration. The writer is the 4-bit field read-modify-write at PC
  `0x00B44894`, whose target `base+0x08` is [O] (E9272 §2.2, E9268 §2). The value is in the
  port-page dump and in the AIF dump at the same offset; the dumps are the only evidence
  that the AIF aperture sees it.
* **AIF view to port view.** `+0x804 = 0x440` (PC `0x0054017C`), `+0x818 = 1` (PC
  `0x005401C0`) and `+0x828 = 1` (PC `0x005401C4`) are AIF-page writes [O: their PCs and
  targets, E9264 §4.1]. The port-page dump shows the same words at the same offsets, so the
  port aperture reads them (the dump is itself a read of that aperture).

A second, independent storage would show the port-side word only in the port dump and the
AIF-side words only in the AIF dump. Both dumps carry all four words, so the storage is one.

Receipts [O]:

```
cp-run-230 stderr.log  389a12d773a38879d41c34141eaba7e1ff6d49bbb1f17816238b9db8d0c5391f
cp-run-231 stderr.log  02f99db9cb015c55606a379240ba21ac72c702aeccae3a44eed5bc46763945c3
cp-run-230 summary.json daf42201db9e0b047921bde3da5229151708a286b26a8025c683616b42a1f156
cp-run-231 summary.json efbfc6a9f08a072041bb9c7640a697981feb148eb1f6ad09aafb09d6190cc890
grep -aEic 'addr=0x(f382e|f3a2e)' cp-run-230-alias-couple/stderr.log  # 0
grep -aEic 'addr=0x(f382e|f3a2e)' cp-run-231-alias-diag/stderr.log    # 0
```

Run 231's `UNMAPPED` lines name the still-unmapped sibling pages (`0xf3a2f`, `0xf382f`,
`0xf3a58`, `0xf3858`, `0xf40a0`, `0xf3c80`), the expected fail-closed set.

## 7. Limits

* **[I], not hardware.** The alias is a model rule derived from E9272's [I] reading. It is
  observationally equivalent to the measured guest for the words the image touches, which the
  dumps confirm for this run. Nothing here is a claim about the silicon.
* **One pair only.** `0xF3A2E000`/`0xF382E000`, from the CAMTDL0 group. The TDL groups alias at
  offset 0 (their AIF page is the port base page, no separate window). The CAMTDL1/2 pairs
  are offset `+0x200000` and are unmapped by design.
* **Run 231 is diagnostic.** It runs past the unmapped `0xF3A2F804` write (`--mmio-stop off`);
  the dumps are the state at 20 s, not a claim of boot completion.
* **Single-view behaviour was not re-run** on the new binary. It follows from the code path
  (with one flag the code is the pre-change path), but no receipt on the new binary shows
  `cp-tdlaif-window` alone or `cp-camtdl-ports=1` alone. This is an open item (§9).
* **UNMAPPED list is capped.** `stderr.log` of run 231 has 64 `UNMAPPED` lines, the cap used
  in E9269. Accesses to the two coupled pages are mapped and cannot produce such a line, so the
  zero count for `0xf382e`/`0xf3a2e` is structural, not a sampling result. Other pages past the
  cap are not inspected here.
* **Two views, one storage, no timing.** No clock, status bit, busy flag or interrupt is shared
  or modelled; the `+0x200` descriptor blocks stay zero until the guest writes them, as before.

## 8. Things that did not change

* The default command is byte-identical (no new option; `-M` unchanged without the flags).
* `cp-tdlaif-window` and `cp-camtdl-ports` keep their names, ranges and reset values.
* The AP machine, `a6700_run.py`, `a6700_link_harness.py`, the other CP windows and the
  test modules of other agents are not edited.
* No shared doc or generated file was edited; `knowledge_map build` and
  `render_research_status --write` were not run.

## 9. Next boundary

1. **Single-view re-run on this binary.** One run with `--cp-tdlaif-window` alone and one with
   `--cp-camtdl-ports 1` alone, dumps of `0xF3A2E000:0x1000` and `0xF382E000:0x1000`, to show each
   view is its own storage when the other is off. Needs no code change.
2. **Next AIF pair.** When `0xF3A2F000` (group 1 AIF page, `+0x200000` from `0xF382F000`) is
   taken up, couple it the same way: a second alias at offset 0 of its own storage, with
   `cp-camtdl-ports>=2`. Do not map both as independent storage (E9272 §2.3).
3. **Hardware.** The alias stays [I] until a hardware read of both views of one word, on the
   approved read-only route, shows one value. No such evidence exists yet.
