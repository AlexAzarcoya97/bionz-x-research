# 9295 - A6700 CP: DMAC-to-link wiring and the first observed bank-A publish

Labels: **[O]** measured in a receipt or run log, **[I]** inference, **[A]** action taken in
this change, **[U]** unknown. Follows E9280 section 11 (Path B), which found the wiring gap.

## 1. The gap [O] (source) and the one-line fix [A]

- `sony-a6700-cp.c` `cp_link_chardev_create` assigned `l->dmac = dmac` but no statement assigned
  `CpDmac.link` (the field declared at `sony-a6700-cp.c:927`). The DMAC copy path tests
  `s->link` at `cp_dmac_do_copies` (`if (s->link)`, publish) and `cp_dmac_issue` (flush), so both
  stayed NULL and `cp_link_publish` was never reached. This matches the 10 silent bank-A issues
  with no WRITE frames in `cp-run-260-pathb` (E9280 section 11.2).
- **Fix [A]:** at the create site, mirror the existing assignment:

  ```c
  l->dmac = dmac;
  if (dmac) {
      dmac->link = l;
  }
  ```

  The `if (dmac)` guard keeps `cp-link` off by default: with no `--cp-link`
  `cp_link_chardev_create` is not called, and with `cp-dmac-model` off `dmac` is NULL, so
  `link` stays NULL.
- **Pin [A]:** `tests/test_a6700_cp_link_transport.py`
  `test_dmac_link_pair_is_assigned_at_create_site` asserts both directions at the create site
  (`l->dmac = dmac;` and the `if (dmac) { dmac->link = l; }` block) and that `->link = ` occurs
  exactly once in the CP source.

## 2. Build and binary [A]

- Build under the shared lock, one shell invocation:
  `LOCK=$HOME/qemu-a6700-build/.build-lock; while ! mkdir "$LOCK"; do sleep 10; done; trap
  'rmdir "$LOCK"' EXIT; sh emulators/qemu-a6700/install_machine.sh
  "$HOME/qemu-a6700-build/qemu-10.0.0"; ninja -C
  "$HOME/qemu-a6700-build/qemu-10.0.0/build" qemu-system-aarch64` -> `BUILD_EXIT=0`,
  `hw_arm_sony-a6700-cp.c.o` compiled, `qemu-system-aarch64` linked and signed.
- Snapshot: `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-930dba4b`
  - SHA-256 `930dba4b709dd2283a662e9fc3763ec9b43d6df252a191e1bc5aa759392bd14f`
  - Previous run binary `e0b054f9...` (E9280 section 11.1) is unchanged; `bf959792` was never run.

## 3. Commands [A]

Runner (`QBIN` set to the snapshot; `$PY` = `$HOME/qemu-a6700-build/venv/bin/python`), identical
for both runs except the rundir and socket:

```
$PY -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-262-dmaclink  <FLAGS> --cp-link $TMPDIR/a6700-cp-link-dmaclink.sock
$PY -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-263-dmaclink-ctl <FLAGS> --cp-link $TMPDIR/a6700-cp-link-dmaclink-ctl.sock
FLAGS = --image artifacts/a6700-boot/cp-fw/cpapp-b.bin --tomco artifacts/a6700-boot/cp-fw/tomco.txt
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin --loader --loader-exec
  --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window --cp-aif-family 9
  --cp-f348-window --cp-zpd-window --cp-camtdl-window --cp-tdlaif-ports 3 --cp-camtdl-ports 5
  --cp-dmac-model --cores 4 --timeout 40 --no-hmp-sample --mmio-stop off --dump-klog
  --dump-after 20 --dump-mem 0x019CA560:0x20:cp-link-state
  --preload 0x9a08e00=cp-fw/DmmCfg.bin --preload 0xfe040050=analysis/cp-loader-exec/rec-table.bin
  --preload 0xfe048800=analysis/cp-loader-exec/bksb.bin --preload 0xfe049000=cp-fw/loader_spi.bin
  --preload 0xfe080000=cp-fw/MIS.bin
Peer (bell run only, started after QEMU created the socket):
$PY artifacts/a6700-boot/analysis/a6700-cp-link/peer_cp.py --socket $TMPDIR/a6700-cp-link-dmaclink.sock
  --timeout 120 --connect-timeout 40 --probe bell --bell-delay 1.5
  --receipt artifacts/a6700-boot/analysis/a6700-cp-link/receipt-dmaclink.json
```

Launch notes (no QEMU run was consumed by these): two earlier launches failed before QEMU
started. (a) The runner's `rundir` must precede the options; with it last argparse rejected all
options. (b) The peer exits at once on a missing socket file (`[Errno 2]`), so it must start
after QEMU creates the socket. (c) The shell is zsh, which does not word-split `$RUNFLAGS`;
the successful launch used `${=RUNFLAGS}`. The successful launch ran both QEMU runs in parallel
with fresh sockets; the peer connected after 4 polls of the socket path.

## 4. Results

### 4.1 Bell run `cp-run-262-dmaclink` [O]

- Exit 0, `verdict exited`; stop `read addr=0xf3511008 size=4 pc=0x00b44894` (the fail-closed
  page of `--cp-aif-window2`, not enabled; same as E9280 section 11.1). `qemu_sha256`
  `930dba4b...` and `image_sha256` `61b7fe5c...23559` in `summary.json`.
- `stderr.log` line 451: `a6700-cp-link: BELL ch 0 -> INTID 290 (GIC input line 258), edge`.
- `cp-link-state.bin` words (`0x019CA560`): `0x00000000 0x49 0x4b 0x4c | 0x1 0x16adf80 0x400
  0x4c`; `snd_init_done` (`0x019CA570`) = **1** (control: 0).
- Bank-A issues: 10 (`stderr.log` lines 454, 466, ... 562); each `done bank A q 0: 3 entries,
  40 bytes; status 0x00000001, INTID 403 line 1`.
- **Publish: yes [O].** `stderr.log` lines 458-566 contain `WRITE #1` ... `WRITE #10 to the peer:
  3 parts, 40 data bytes`, each with part lines `part 0 PA 0x403f82020 len 32`,
  `part 1 PA 0x403f82004 len 4`, `part 2 PA 0x403f83ce8 len 4`. No `link refused` and no
  `refused the WRITE frame` line.
- **Peer receipt** `analysis/a6700-cp-link/receipt-dmaclink.json`: `ok: true`, `failure: null`,
  `error_received: null`; HELLO in (`role CP, max payload 4096`), **10 WRITE frames in**
  (`seq 1`-`10`), `bell {ch 0, kind EDGE, delay_s 1.5}`, `counts {in: 11, out: 2}`. The peer
  `peer-dmaclink.out` reports `connect ok, hello ok, bell sent, closed by peer`.
- **Frame 1 (seq 1), decoded by `tools/research/a6700_link.py` `decode_body(WRITE)` [O]:**
  `Write(space=AP, parts=(WritePart(pa=0x403F82020, data=32 bytes),
  WritePart(pa=0x403F82004, data=01 00 00 00), WritePart(pa=0x403F83CE8, data=01 00 00 00)))`.
  The 32-byte slot is `c0 fe e1 01 00 00 00 00 28 00 00 00 fd 08 92 80 a5 a5 a5 a5 01 00 00 00
  00 00 00 00 00 fe e1 01`.
  Raw payload hex (seq 1, 96 bytes):
  `01030000000000002020f8030400000020000000000000000420f803040000000400000000000000e83cf803040000000400000000000000c0fee1010000000028000000fd089280a5a5a5a5010000000000000000fee1010100000001000000`
- **CAM_INIT context: unchanged [O].** `klog.strings.txt` lines 45-49 in the bell run are the
  same as the control and E9280 section 11.3: task `CAM_INIT (tid:0x0000009a)`, cpu 3,
  `cause: 4(data abort)`, `translation fault, page (DFSR: 0x00000807, DFAR: 0x00000000)`.
  Boot-log order (`boottime.strings.txt`): line 91 bell handler, 92 `ADAM_BOOT`, 93 `Snapshot
  Debug Image Saved`, 94 `Entering Exception Monitor`, 95-97 `Exception detected from other core`
  (unchanged from E9280).

### 4.2 Control `cp-run-263-dmaclink-ctl` (no peer) [O]

- Exit 0, `verdict exited`; `qemu_sha256` `930dba4b...`, `cp_dmac_model: true`.
- `publish/WRITE` lines: **0**; `issue bank A`: **0**; no `BELL` line; `snd_init_done` = 0.
- Its `stderr.log` ends at line 449 with `chardev closed; the peer is no longer ready` (the
  runner's teardown, no HELLO exchanged).
- Same `CAM_INIT` data abort (DFAR 0, DFSR 0x807, klog lines 45-49).

## 5. Hashes [O]

| Artifact | SHA-256 |
| --- | --- |
| `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-930dba4b` | `930dba4b709dd2283a662e9fc3763ec9b43d6df252a191e1bc5aa759392bd14f` |
| `cp-run-262-dmaclink/summary.json` | `bff69d7f70e3ddd93700939675b091d36ebe1e584d6277896532b3be204e8a24` |
| `cp-run-263-dmaclink-ctl/summary.json` | `466c08478ede802258a76b42699d525309da45e873ea96e8b39104ed4f987803` |
| `analysis/a6700-cp-link/receipt-dmaclink.json` | `35ba7ad403d991be1cb55dea1bea9a894027ce3a3d122a59f89cc2b1daa5a709` |

The CP image is `cpapp-b.bin` `61b7fe5c...23559` and the DmmCfg preload is `c1d7f0aa...ba65cd`,
both as in E9280 section 9.

## 6. Focused tests [O]

`$HOME/qemu-a6700-build/venv/bin/python -m unittest tests.test_a6700_cp_link_transport
tests.test_a6700_cp_dmac tests.test_a6700_cp_run -q` -> `Ran 104 tests ... OK`. The argparse usage
text printed in the output is from a negative-path test; it is not a failure. The full suite was
not run (scope).

## 7. Interpretation

- **[O]** The one-line wiring fix is sufficient to reach the publish path: the bank-A copies of
  the bell run now emit WRITE frames to the peer, and the peer receives and decodes them.
- **[O]** The control, with no peer and no bell, emits none, so the frames are caused by the bell
  release and the DMAC path, not by the boot alone.
- **[I]** This closes the E9280 section 11.4 question "does the publish path ever fire"; it does not
  close the ordering question.
- **[U]** Whether the 10 bank-A issues run before or after the CAM_INIT translation fault. The
  stderr has no timestamps and `klog` is dumped once at 20 s; this run adds no ordering stamp.
  So "the send threads run past the fault" stays open. The WRITE frames show that bank-A copies
  complete and reach the link after the bell; they do not place the fault relative to those
  copies, because no timestamp orders them.

## 8. Next boundary

1. Add an ordering stamp (QEMU virtual-clock time or sequence number) to the bell, each bank-A
   issue, the WRITE frames and the monitor entry, or dump klog at a sweep of times and count
   issues per dump (E9280 section 11.6 item 2). This is the only way to settle the ordering.
2. Whether the AP side accepts the WRITE frames into its shadow (AP-side consumption) is not
   claimed here; the peer is a receipt-only probe and sends no ACK.
3. No link frame is claimed beyond the ten WRITE frames above, and no shared doc, map or status
   output was regenerated by this record.

## 9. Files touched [A]

- `emulators/qemu-a6700/hw/arm/sony-a6700-cp.c`: one assignment block at `cp_link_chardev_create`.
- `tests/test_a6700_cp_link_transport.py`: one pin test added.
- New evidence and run artifacts: this file; `artifacts/a6700-boot/cp-run-262-dmaclink/`,
  `cp-run-263-dmaclink-ctl/` and their `.run.out` files; `analysis/a6700-cp-link/receipt-dmaclink.json`
  and `peer-dmaclink.out`; the snapshot binary above.
- Not touched: the AP machine, the runners, the harness, other agents' tests, shared docs, the
  map, the generated status images, and `feat/a6700-cp-sim-e9229`.
