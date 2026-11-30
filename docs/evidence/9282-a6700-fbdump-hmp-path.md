# E9282 - `a6700_fbdump capture` HMP file-path defect: fix and unit verification

Status: **tool fix and unit tests only.** No QEMU run, no capture run, and no
guest observation were made for this record. The fix is verified at the
source/unit level; a live capture with an absolute `--out-dir` is still to be run.

## 1. Bug

`capture` sends `pmemsave <ram_base+pa> <size> <file>` over HMP. Two facts
combine:

- HMP parses the `size` argument with its C-expression parser, so a `/` in the
  file argument is read as division.
- HMP resolves a relative file name against the QEMU process's working
  directory, which the `capture` client cannot change.

Observation, from E9271 (`docs/evidence/9271-a6700-display-scanout.md`,
sections 6 and 6.2), reproduced without a boot (`-S`, no disk):

```
(qemu) pmemsave 0x438fb4100 4096 /var/folders/.../x.raw
invalid char 'v' in expression
```

A bare `x.raw` succeeds. E9271's cross-check run `run-cp-scanout1-fb` worked
around the defect by starting QEMU with cwd at its `fb/` directory and passing
the bare name `tapcross.raw`. The tool itself still passed the absolute
`out_dir / name.raw` path, so `capture` failed for every default (absolute)
output path.

## 2. Fix (`tools/research/a6700_fbdump.py`)

- `pmemsave_command` now refuses any `/` in the file argument, in addition to
  the existing space refusal. Its input is the name as QEMU must see it.
- `capture(..., qemu_cwd=...)` takes the directory the QEMU process runs in
  (required; must be an existing directory).
  - If the requested output directory **is** `qemu_cwd`, the HMP name is the
    bare target `<region>.raw` (the E9271 workaround, now automatic; the
    receipt keeps the same `pmemsave_command` form as the old relative case).
  - Otherwise the HMP name is `fbdump-stage-<region>.raw`. QEMU writes it into
    `qemu_cwd`. The tool then verifies the file's size and moves it with
    `shutil.move` to the exact requested `out_dir/<region>.raw`. The receipt
    records `hmp_file`, `qemu_cwd` and `staged_from`.
  - The tool refuses to send `pmemsave` if the staging name already exists in
    `qemu_cwd`, so nothing unrelated is overwritten.
  - If QEMU did not write the file into `qemu_cwd` (the operator gave the wrong
    `--qemu-cwd`), the capture fails closed, with a message that names
    `--qemu-cwd`. It does not search elsewhere.
- Region names must match `^[A-Za-z0-9][A-Za-z0-9_.-]*$`, because they become
  file names and HMP arguments.
- `out_dir` is resolved before use, so output locations are exactly the
  requested ones (verified in tests, against resolved paths).
- New CLI option `capture --qemu-cwd DIR`. Its default is the tool's current
  directory. This matches how E9216 and E9271 were run, but it is an
  **assumption**: `a6700_run.py` starts QEMU without `cwd=`, so the QEMU working
  directory is inherited from the launcher and is not recorded. Pass
  `--qemu-cwd <rundir>` explicitly for a run started elsewhere.
- Unchanged: `convert`, `list-presets`, the guest-time guard, the cross-body
  refusal, the HMP command allow-list (`pmemsave` only), and the size check.
- The space refusal for `--out-dir` is kept as before (a conservative rule; the
  HMP name is now always bare, so this refusal is no longer required by HMP).

## 3. Tests (`tests/test_a6700_fbdump.py`)

Command:

```
$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_fbdump -v
```

Result: `Ran 37 tests ... OK`, exit 0. The new or changed cases cover:

- `pmemsave_command`: an absolute path is refused (message names the bare-name
  rule); a relative subdirectory is refused; a bare name gives the expected
  line.
- `capture` with an absolute `out_dir` under a separate run directory: the sent
  HMP line ends with the staging name and has no `/`; the file lands in the
  requested directory; the staged copy is removed from the run directory.
- Direct case (`out_dir == qemu_cwd`): bare target name, no staging.
- Existing staging name: refused before any `pmemsave` is sent; the existing
  file is left unchanged.
- QEMU writing elsewhere than `qemu_cwd`: fails closed; the error names
  `--qemu-cwd`.
- `qemu_cwd` missing or not a directory; invalid region names (`../escape`,
  `a/b`, `-x`, `has space`, empty): refused, with no `pmemsave` sent.
- CLI `capture` with an absolute `--out-dir` (HMP connect patched to the fake
  socket): exit 0, file at the requested location, no staging file left.
- CLI `--qemu-cwd` missing directory: refused.
- Existing tests kept (preset end-to-end, all-zero reporting, cross-body refusal,
  size mismatch fail-closed, guest-time guard, convert/list-presets CLI).

The `FakeSocket` now resolves relative `pmemsave` file names against its `cwd`,
as QEMU does, and absolute names as-is.

## 4. Hashes (at the time of this record)

```
6b2e73a4abfed1bb3ffe6276c6adc062bb8352a4f687dfbc21ec1e3ece64d1c7  tools/research/a6700_fbdump.py
26c68d5649bf3df39bd32ad3864672af3a8e79478fa33dd8df001bb3954959c7  tests/test_a6700_fbdump.py
```

Both files are ASCII-only (English-only repository policy). The changes are
uncommitted in the working tree.

## 5. Limits and open items

- **Not verified on a live QEMU.** This record makes no claim about a capture
  run, about guest content, or about the framebuffer. The first live capture
  with an absolute `--out-dir` (for example, E9271's `run-cp-scanout1-fb` setup
  repeated without the `cd`) is still to be run and recorded.
- The `--qemu-cwd` default is an assumption (section 2). A wrong value makes the
  capture fail closed, but QEMU may leave one `fbdump-stage-*.raw` in its real
  working directory before the tool reports the failure.
- The HMP expression parser was tested only through the fake socket. The
  property the fix relies on (a `/`-free name after the size argument is
  accepted) is the one E9271 reproduced without a boot (`tapcross.raw`). The
  staging name uses the same shape.
- `E9271`'s receipts are not modified by this record; they remain correct for
  the workaround run that produced them.
- Shared docs and the knowledge map were not updated, per the task constraints.

## 6. Live verification (`run-cp-fbdump-abs1`)

Status: the **capture path is verified live** (absolute `--out-dir`, staged
HMP name, move, receipt). The **draw-#1 content is not verified**: the capture
ran before draw #1 happened, so its all-zero raw matches the known hash only
as a buffer value (section 6.4).

### 6.1 Inputs and commands

- Binary: `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-2f89ef55`,
  sha256 `2f89ef5513d568903a7dd76dc4cee016aa1c18b33ba583d3e60c4763ac1cc2ec`.
  Chosen because it is the newest binary with the `cp-img-set-ack` /
  `cp-adf-status-reply` strings that has a prior run reaching draw #1
  (`run-cp-adfstatus2`, `draw #1 fill16 ... dst=0x38fb4100`). The newer
  `e0b054f9` (14:59) has the same strings but no run that reached draw #1.
- Image: `artifacts/a6700-boot/emmc-full-live2.img`, sha256
  `155f0afe2646ac35181f2268d7426c4f5a6b94e77afc3b7bdd1a51d07f7abea8`.
- Run directory: `artifacts/a6700-boot/analysis/run-cp-fbdump-abs1` (QEMU cwd).
- Boot (from the repository root, with `PYTHONPATH` set to the root):

  ```
  A6700_EMMC=<repo>/artifacts/a6700-boot/emmc-full-live2.img \
  QBIN=<repo>/artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-2f89ef55 \
  $HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_run <RUN> \
    --machine-opts "<E9271 option set>,cp-img-set-ack=on,cp-adf-status-reply=on,display-scanout=on,scanout-dir=<RUN>/scanout,scanout-max-frames=8" \
    --timeout 100 --snapshot-at 22 --keep-big-logs
  ```

  `<E9271 option set>` is the option string of E9271 section 6 (`gpe-execute=on`
  through `cp-adf-async=on`). The two AP reply options are those of
  `run-cp-adfstatus2`. `scanout/` must exist before launch (the machine refuses
  a missing `scanout-dir`).
- Capture (read-only `pmemsave` only):

  ```
  $HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_fbdump capture \
    <RUN>/hmp.sock --out-dir <RUN>/fb-abs --preset a6700-ui-osd:0x38fb4100 \
    --uart-log <RUN>/uart0.log --qemu-cwd <RUN> --timeout 30
  ```

### 6.2 Results

- Launch 1 failed at 0.1 s (`scanout-dir ... is not an existing directory`),
  before any boot. Its launcher files were removed and the run was relaunched
  with `scanout/` created. This was an operator error, not a tool defect.
- Capture exit 0. Guest time at capture: `11.485479` s (guard passed).
- Printed HMP line: `pmemsave 0x438fb4100 614400 fbdump-stage-a6700-ui-osd.raw`.
  It contains no `/`. The raw was moved to
  `<RUN>/fb-abs/a6700-ui-osd.raw` (the requested absolute directory, outside
  QEMU's cwd).
- Receipt `fb-abs/a6700-ui-osd.receipt.json`: `mode` capture; `pa`
  `0x38fb4100`; `pmemsave_command` as above; `hmp_file`
  `fbdump-stage-a6700-ui-osd.raw`; `qemu_cwd` `<RUN>`; `staged_from`
  `<RUN>/fbdump-stage-a6700-ui-osd.raw`; `raw_bytes` 614400; `analysis`
  `all_zero=true uniform=true nonzero_pixels=0/307200`.
- No `fbdump-stage-*` file remained in the QEMU cwd.
- Hashes: `fb-abs/a6700-ui-osd.raw` sha256
  `34c69899504b36f13e8b22120cf0fd894e61fcd6b046fb8535b79cc491fa3b3f` (equal
  to the sha256 of 614400 zero bytes, checked separately);
  `fb-abs/a6700-ui-osd.png` sha256
  `081b2e3b1edeac2e546f749d5d7194594a4a7de6d03229c2a06359987d2cbdf6`.

### 6.3 Runner state

- QEMU pid `65899` (the foreign QEMUs were not touched). The runner ended it
  at its 100 s wall timeout (`exit_status: timeout after 100.0 s (killed)`).
- `summary.txt` reports `gate_reached: dma-copy`, `stall_verdict: running`.

### 6.4 Open: draw #1 was not reached

- `run.out` and `model.log` contain no `draw #1` line, and `scanout/` stayed
  empty. The guest clock stalled between about 5.4 s and 10.5 s of wall time
  and reached only 11.86 s at the timeout. The 22 s `--snapshot-at` point was
  not reached in the wall budget.
- The all-zero raw is therefore a pre-draw read of the buffer. It is not the
  E9271 draw #1 snapshot. Its hash equals the E9271 value only because the
  content is zero in both states.
- Next step (not done in this round, one live verification only): repeat with a
  longer `--timeout` and capture only after `draw #1` appears in `run.out`.

### 6.5 Tests and code

- `tests.test_a6700_fbdump` before the run: `Ran 37 tests in 0.948s ... OK`.
  After the run: `Ran 37 tests in 1.537s ... OK`.
- No code change was needed. `tools/research/a6700_fbdump.py` and
  `tests/test_a6700_fbdump.py` are unchanged in this round.
