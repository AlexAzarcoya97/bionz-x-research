# ILCE-6700 CP simulator — next-session handoff (post-registration backlog)

This is a handoff, not a result. The technical contracts are numbered evidence
E9230–E9297 (E9297 is the newest record on disk). The run receipts are E9218–E9229
and the boot lines cited inside E9245–E9297. [`README.md`](README.md) is the
navigation index.

## Repository state

| Item | Value |
| --- | --- |
| Branch | `feat/a6700-cp-sim-e9245` |
| Commit | the E9245–E9297 work is committed on `feat/a6700-cp-sim-e9245` as thematic commits (`git log origin/main..HEAD`), rebased onto `origin/main`; it is the PR head |
| Map | `knowledge_map build` and `check` pass; newest registered record E9297 |
| Full suite | **green.** The receipted run is `artifacts/a6700-boot/analysis/full-suite-e9297-green.log`: `Ran 4053 tests`, `OK (skipped=431)`. The earlier red run `full-suite-e9297.log` (`FAILED (failures=8, skipped=431)`) is kept as history; its seven generated-doc drift failures were fixed by `render_research_status --write`, and the stale `adfstatus` pin below was corrected. The status count is updated from the last green value (3794) to 4053 |
| QEMU snapshots | `artifacts/a6700-boot/qemu-snapshots/`. Each receipt pins its binary hash in its own record |

`artifacts/` is git-ignored. The run directories and snapshots on this host are the
receipts.

## Resolved: stale heartbeat pin

- `tests/test_a6700_cp_dmatx.py:339` (`test_heartbeat_suffix_is_flag_gated`) asserted
  the heartbeat format ends `imgset, dmatx);`, which predated E9275's `adfstatus`
  field in `emulators/qemu-a6700/hw/arm/sony-a6700.c:7282`. The pin now reads
  `imgset, adfstatus, dmatx);`. The green run above includes it.

## Post-PR backlog (ordered)

1. **ST5–ST7 implementation (F24, C108).** Implement the three rows from E9292
   (`0x0429` ACK-only, `0x0500` ACK-only, `0x0147` ACK + 12-byte status-0 reply) in
   the `cp-adf-status-reply` gate, with the matchers and tripwires of E9292 section 6.
   Acceptance is the E9292 section 7 head walk (22 → 25, then the `0x912503D0` row).
2. **`cp-rdcl0-groups=N` (F23, C107).** Implement the counted family from E9291
   section 8 (two pages per group, never the AIF page `B+0x1000`). Expected stops are
   recorded in E9291 section 9; the flag set must include `--cp-camtdl-window`.
3. **CAM_INIT overlay (F25, C116).** Build the overlay Backup with the type-8 payload
   for item `0x6C` (candidate `0x5_00000000`, stock file untouched), run the static
   check, then one overlay run that records the store to `0x80000000`. Open question
   Q1 (the retail map-A value) needs the unit's own BK4 dump, which is not available.
4. **CID patch and rm2 binding (F27, C111).** Decode `Backup_read_multi` and the
   `0xF968` default (E9294 M1c), write the root-`0x20` stand-in record as a documented
   `[A]` record, then the eMMC CID patch of E9289 section 3 with its acceptance rows.
5. **W-family roadmap (F23, C101).** Continue the windows W1–W25 of E9280 one page per
   stop. W12, W18 and W24 need their `+0x810` contract first; W22 needs a census.
6. **DWC3 M2 (F26, C114) — needs a go-ahead.** The identity stage passes and A-04 fails
   at `setup_cxd_uphy` (-110). Identifying the PHY poll needs either the Sony
   disassembly or one diagnostic run with `-d unimp` and a read trace, which changes the
   observer. Do not start M2 before that call.
7. **VFX completion (F28, C104–C105) — needs a control run.** E9290's TB trace is
   inconclusive. A control run with a PC known to execute at boot must show that
   `-dfilter` emits lines before any reading of the comp handler can be trusted.
8. **F17 ordering stamp (H20, C113).** The first bank-A publish is observed. Add an
   ordering stamp to decide whether the send threads run past the CAM_INIT fault, and
   record AP-side acceptance separately.

## Known limits to keep visible

- E9261–E9289 were registered from their opening, result and correction passages. Only
  E9259, E9290–E9297 and E9205–E9244 are in `deep_reviewed`. An earlier revision of the
  map comment claimed full reads for E9245–E9260; that claim is withdrawn.
- The E9295 WRITE frames show that the link received them. They do not show AP
  acceptance or ordering (H20).
- The E9293 bit-5 set and clear writes are not logged, so bit 5 latching is `[U]`.
- The eMMC CID value and the rm2 root binding are simulator stand-ins `[A]`, not
  hardware evidence.
- The VFX completion source has no receipt; the earlier 'blocked on VFX' claim
  (E9286) is not backed by a run (E9290 section 3.3).

## Reproduce the current CP state

Use a fresh run directory. Exact flags and hashes are in each record: E9295 (the link
bell run with `--cp-link`), E9291 (the RdcL0 census order), E9297 (the CAM_INIT static
check). The expected fail-closed stop with the E9281 flag set is `0xF3410158` at PC
`0x0076CA86` (the RdcL0 group, not an AIF block).

## Session hygiene

- One QEMU-owning agent per gdb port; the CP runner uses no gdbstub.
- Read `docs/A6700_SESSION_SETUP.md` §2.7/§3 before Ghidra or QEMU work, and
  `docs/A6700_ADDRESS_MAP.md` for address conversions.
- Ghidra: shared `/cp/cpapp-b.bin` on 8089 (`ARM:LE:32:v7`, base `0x108000`);
  AArch64 loaders on 8092; the appFw bridge on 8090; the av-cam v2 program has its own
  read-only bridge.
- Preserve failed receipts. No camera, USB, SD or host `/dev/mem` access in ordinary
  simulator work.
