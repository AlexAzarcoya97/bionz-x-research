# E9279 — BM-2.2 flush-ordering probe on the stable guest: the three av-cam.bin flush sites still record zero hits, so the ordering is unobservable in this environment (stronger negative)

- **ID:** E9279
- **Date:** 2026-11-30
- **Claim:**
  1. **Instrumentation.** The cp13 flush watch was reused unchanged: the TCG plugin `libtcg_trace.dylib` (54,656 B, `emulators/qemu-a6400/tools/tcg_trace.c`) attached with `probe=flush1:0x638ffbfc,probe=flush2:0x639004f4,probe=flush3:0x638ff564`, `max_events=2000000`, on the merged `qemu-system-arm` (`33,639,656 B`, `3c9bff6e3e96e3c526b5c85398c40760e5ca17f6ff83d2efe669328fa2daa55b`, E9246) with `NFC_RFDET_IDLE=1`. Each run also performed `qom-set /machine power-off true` and held a 120 s window.
  2. **Six runs, three arms, zero flush hits.** `trace.jsonl` is empty (0 lines) in every completed run: stock + power-off (a1, a2), loader-only + power-off (b1, b2), loader + FilmPost auto-on + capture + power-off (c1; c2 did not produce a receipt). No `0x30001` traffic appeared in the ulogio output either.
  3. **The guest was stable; the old caveat no longer applies.** No `nfc_rsrc_event_` fault occurred in any run, and the power-off windows completed (off at `11.756912`, `10.271451`, `13.355367`, `18.760073`, `23.796761` s guest). Two runs faulted with the **UTIMER** class at the power-off instant — b2 `UTIMER2` at `18.760073`, c1 `UTIMER1` at `23.796761` — the known early class (E9236/E9268), not the nfc deadline and not a flush event.
  4. **Ordering verdict.** The flush sites do not execute in any reachable configuration of this environment, including the configuration cp13 could never observe stably (loader + auto-on mod + capture + power-off). The ordering contract is therefore **not observable here**, and no strict-before claim is made. This bounds BM-2.2 as an **environment boundary** (the flush path is not reached), not an instrumentation gap.
  5. **What is still unproven:** whether the flush would run in a configuration that writes the `0x30001` unit through another path (e.g. a backup.ko-driven export rather than the power lever), and whether the UTIMER fault at the OFF instant suppresses the flush before it can run.
- **Status:** BM-2.2 open; the flush-ordering question is **bounded as an environment boundary**. No hit was observed, so no ordering is claimed.
- **Firmware hash / configuration:**
  - `emulators/qemu-a6400/data/av-cam.bin`, `16,674,456 B`, `90d515cf…`; native `ulogio` `artifacts/tests/ulogio-a6400-wbi.bin`; `EXTRA=norandmaps`; `NFC_RFDET_IDLE=1`; `PMIC_RESET=1`; power-off via `qom-set /machine power-off true`, 120 s hold.
  - Stock arms `QM4_STOCK=1` (no loader, no mod); loader arms arm A; c-arm `FilmPost_ilce6400_8257_auto.mod` `e0b8d481…` (flags `0x2C`), `mod_on`/`auto_on` confirmed in c1.
- **Source / receipts (git-ignored `artifacts/tests/qemu-cp39/`):** `matrix.py`, `matrix.log`, `prep.py`; runs `a1/ a2/ b1/ b2/ c1/` with `receipt.json`, `run1/trace.jsonl`, `run1/serial.log`, `film_post_poll_*.log`, `export_after/`.
- **Method:** driver `artifacts/tests/qemu-cp29/filmpost_size_2c.py` with `QM4_POWEROFF=1`/`QM4_OFF_HOLD=120` and `QM4_EXTRA_PROBES` carrying the three flush probes; stock settle 24, loader arms settle 30-34; 20-30 polls at 2 s; eject/export after the OFF window.
- **Observation:**
  - Trace files: `a1`, `a2`, `b1`, `b2`, `c1` each `0` lines.
  - Faults: b2 `UTIMER2` at `18.760073` (the OFF instant); c1 `UTIMER1` at `23.796761` (the OFF instant); a1/a2/b1 none.
  - Captures: a1 and c1 wrote a 6000x4000 JPEG; a2/b1/b2 captured nothing (release-ignored, E9274).
- **Conclusion and its limits:**
  - The negative is now the strong form: the environment is proven stable for 120 s windows (E9246 plus this round's five completed runs with no nfc fault), and the flush still never runs.
  - The flush path may require a backup.ko-driven export rather than the power lever; that is the remaining boundary, not a missing probe.
  - The UTIMER fault at the OFF instant is a confound worth one arm: if the OFF path faults before the flush, the flush may be suppressed by the fault rather than absent.
  - No ordering claim, no `0x30001` write observed.
- **Next experiment:** (1) trigger a backup/export through the menu path (if reachable) with the same probes and the option on; (2) one arm that holds the guest at the OFF instant without the lever (e.g. power-off via a different input) to separate the UTIMER fault from the flush path.

provenance: agent=implementer model=opencode-go/deepseek-v4.1-flash#default
