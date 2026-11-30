# ILCE-6700 CP simulator — next-session handoff

Status at the end of the E9229 work. This is a handoff, not a new result.
The run receipts are E9218–E9229; the technical contracts are numbered evidence
E9230–E9244. [`README.md`](README.md) is the navigation index.

## Repository state

| Item | Value |
| --- | --- |
| Branch | `feat/a6700-cp-sim-e9229` |
| Commit | PR [#798](https://github.com/ivica00/bionz-x-research/pull/798) head (work `77984a37` plus the handoff/evidence-layout commits) |
| Base | `origin/main` `f7ca7607` (rebased; the E9217 commit is included) |
| Full suite | **3547 tests OK, 411 skipped** (`~/qemu-a6700-build/venv/bin/python -m unittest discover -s tests -q`) |
| QEMU snapshots | `artifacts/a6700-boot/qemu-snapshots/` (`f435bee3…` E9227, `6193ca73…` E9228, `a5902a17…` E9226, `b0acf69a…` E9229) |

`artifacts/` is git-ignored; the run directories and snapshots on this host are
the receipts. Never cite a short hash without the record that pins it.

## What works now

- **Real loader:** `cp-loader-exec` starts `loader_spi.bin` at `0xFE049000` in
  AArch64 EL3; all four cores pass the loader mailbox release, cpapp's four-core
  step barrier (`0x607930`) reaches `steps 5,5,5,5` / stage `0x0D`, and the
  recorded `eret` enters AArch32 EL1 at `0x108000`.
- **Unit config / init:** with the constructed map-B `Backup` and
  `DmmCfg@0x09A08E00`, the registry is `0x025B6A68`, the whole `tsk_init`
  sequence runs through `0x00f0`/`tsk_init end` (with `cp-timer-irq` and
  `cp-dma-window`), and cpapp continues to the AIF/AIC port family.
- **AP side of the link:** `cp-link=<chardev>` publishes 27 bank-A frames, acks
  the first, raises P17.4/INTID 92, completes the bank-B `READ_REQ`/`READ_RESP`
  pull (`reads_served 1`), fails closed on wrong id/len, and no longer blocks
  the VM on a stalled peer. The co-sim harness validates the protocol against
  the C endpoint.

## Current frontiers (map F12/F14/F17/F18/F19)

| Frontier | State | Next concrete step |
| --- | --- | --- |
| **F18** AIF/AIC ports | open | Decode/model `0xF3511008` (port 17), then `0xF3C11008`, `0xF3822008`, `0xF3580000` one measured page at a time; keep `cp-aif-window` default-off |
| **F19** `0xF3480000` | open | Decode the 64 KiB line/timing-like group at `0x7744BC`; do not map it as one blanket page |
| **F17** CP-side link endpoint | open | Implement ring/DMAC/doorbells/INTID 289/290/403 against `9239-a6700-cp-dmac.md`; `a6700_link_harness.py --side cp|both` is ready and fails closed until it exists |
| **F14** stock Backup generation | open | Implement the specified `cp-backup-slot=a|b|ring`/`cp-placement`; block 0 is live/inconsistent, block 1 self-consistent; stock still aborts at `0xC0135E` |
| **F12** first content frame | open | After the CP link/display path, answer `osdTrans 0x2001` and capture a non-zero framebuffer with a recorded draw count |
| **UI** | **not working** | No visible frame; AP first draw is all-zero, CP display/OSD is early |

## Reproduce the current success

Use a fresh run directory; never reuse one. The exact commands and hashes are in
E9227/E9228. Shape:

```sh
python3 -m tools.research.a6700_cp_run artifacts/a6700-boot/cp-run-<new> \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window --cp-aif-window \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin \
  --dump-klog --dump-after 20
```

The expected tail is `tsk_init end`; with `--cp-aif-window` the first stop is
`0xF3511008` (otherwise `0xF3411008`). Keep `mmio-stop=on` for real receipts.

## Open issues to keep visible

- **Constructed inputs:** the map-B `Backup` patch and `DmmCfg` preload are
  `[A]`; the stock volume block 0 is live but inconsistent with the manifest.
- **Declared stand-ins:** `cp-pcie-ep=respond` (`STBY/JUMP`), the two PCIe
  controller pages, `cp-timer-irq` and the plain AIF/DMA windows. No status or
  completion bit is invented without a record.
- **Default no-timer path** is not reproducible on this host: `cp-run-122`
  enters the exception monitor between `0x0030` and `0x0094` with no UNMAPPED;
  all timer-IRQ runs are stable. Do not treat a timeout as success.
- **Link:** CP endpoint absent; `READ_REQ/RESP` is one pull per run; steady-state
  acking, guest-side `pmemsave` consumption proofs and non-blocking behaviour
  under long runs remain open.
- **Security/ISA:** the eret enters secure AArch32 EL1; QEMU's GIC has no
  security extensions. Secure/non-secure behaviour is unmodelled.
- **No visible UI:** do not claim one; the first AP GPE draw is all-zero.

## First five tasks for the next session

1. Add `cp-aif-window` for `0xF3511000` and record the next stop (F18).
2. Decode `0x7744BC` / `0xF3480000` as a 64 KiB group with a measured contract (F19).
3. Implement the CP-side link endpoint from `9239-a6700-cp-dmac.md` and run
   `a6700_link_harness.py --side both` (F17).
4. Implement `cp-backup-slot=b|ring`/`cp-placement` and run the five acceptance
   rows without the manual Backup patch (F14).
5. Once the link and display path exist, drive `osdTrans 0x2001` and capture a
   non-zero frame with a draw count; only then revisit the UI claim (F12).

## Session hygiene

- One QEMU-owning agent per gdb port; the CP runner uses no gdbstub.
- Read `docs/A6700_SESSION_SETUP.md` §2.7/§3 before Ghidra or QEMU work.
- Ghidra: shared `/cp/cpapp-b.bin` on 8089 (`ARM:LE:32:v7`, base `0x108000`);
  AArch64 loaders on 8092 (`AARCH64:LE:64:v8A`).
- Preserve failed receipts; no camera, USB, SD or host `/dev/mem` access in
  ordinary simulator work.
