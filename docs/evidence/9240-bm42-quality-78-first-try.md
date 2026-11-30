# E9240 — BM-4.2 quality-78 first try: the overflow skip is gone and the handler dispatches 3/3, but it never returns and no receipt exists

- **ID:** E9240
- **Date:** 2026-11-29
- **Claim:**
  1. **The build.** `FP_BASE_Q` added to the quality ladder (`film_post_mod.c:1291`, `#ifdef`-only; default 96/85/92 unchanged) and built with `FP_SINGLE_PASS` on the marker-bearing both-hooks auto-on source: `artifacts/tests/qemu-cp31/baseq/FilmPost_ilce6400_8257_q78.mod`, `37,796 B`, `3c16bc0eb9e65a63…`, flags `0x2C`, 2 hooks (`0x079DFE9A` / `0x079DFE1C`), RLC1 libmpr `0x07144000`. The quality ladder's first try is now 78, the value the original ladder used as its *second* try, so the first pass is expected to fit the destination budget.
  2. **Unicorn (`/tmp/uc-venv`, `--target ilce_6400_8257`): 5 pipeline checks PASS** — `4:2:2` (orig 18473 → out 7714, halo 53.8/38.7/36.6, mid_std 1.30), `4:2:0` (15271 → 7069), grain-only (mid_std 2.98), halation-only (halo_r 77.7), headerless (17824 → 7052). One harness assertion fails: "Diag check 1" expects `fp_prb ` after `qual_idx == 3` (`test_mod_v2_unicorn.py:656`), and the marker (tramplog) source replaces `process_still_info` with logging, so it logs `fp_ws_after_orig ret=12345678` instead. That assertion is a property of the diagnostic source, not of `FP_BASE_Q`; the pipeline checks are the ones that bear on the encode.
  3. **Four timed captures** (settle 30/32/34/33, no gate, 20-poll window, marker build):

     | run | shutter (guest) | `fp_ws_enter` | `after_process` | `fp_jpg` | JPEG | fault |
     |---|---|---|---|---|---|---|
     | r1 | 19.038639 | **yes** (`r0=00130eb8 r1=20f7bb3c r2=20f79f8c r3=00000001`) | no | no | none | none |
     | r2 | 19.343183 | **yes** (`r0=00144698 …`) | no | no | none | none |
     | r3 | 21.375757 | **yes** (`r0=0cc350e0 …`) | no | no | none | `34.898436` |
     | r4 | 19.328672 | no | no | no | none | at `19.328672` (shutter instant) |

  4. **The overflow skip is fixed; the return is not.** Unlike E9239's p3 (`fp_skip ovfl 0009782d:00378000`), no run now reports an overflow — quality 78 fits the budget and the handler proceeds to encode. r4 is the exception at the other end: it dispatched nothing and faulted at the shutter instant, the same early failure E9239 saw in p1. But `fp_ws_after_process` never appears in any run, no `fp_jpg` is written and no JPEG reaches the card. The handler therefore enters and does not return: r3 died at `34.898436` (13.5 s after its shutter), and r1/r2 show no completion inside the 20-poll window (their guest clock reached ~29 s, before a ~11 s single pass starting at ~19 s could be observed to finish).
  5. **Verdict.** QM-4 is **not** satisfied: no `fp_jpg`, no modified JPEG, no reopen. The quality-78 lever fixed the failure mode it targeted (the skip) and exposed the next one: the encode itself does not complete inside the ~36 s deadline (or hangs).
- **Status:** QM-4 / BM-4.2 remain open.
- **Firmware hash / configuration:**
  - `emulators/qemu-a6400/data/av-cam.bin`, `16,674,456 B`, `90d515cf…`; E0785 media env + native `ulogio` + `norandmaps`; settle 30-34; `QM4_READY_MODE=none`; 20 polls at 1 s.
  - Mod `3c16bc0e…`; guard `7fbeb06a…`; core FNV `0x7f740492`; every run logged `core_load`/`mod_on`/`auto_on`.
- **Source / receipts (git-ignored `artifacts/tests/qemu-cp31/`):** `build_q78.sh`, `baseq/` (objects, `.mod`, `FilmPost.mod` alias for the suite), `matrix.py`, `matrix.log`; runs `r1-r4/` with `receipt.json`, `readiness.json`, `polls.json`, `film_post_poll_*.log`, `run1/serial.log`, `export_after/`.
- **Observation:**
  - Build note: an output directory named `q78` false-positives the build's NEON check (`q[0-9]+` matches the path); the directory was renamed `baseq`.
  - r1/r2 dispatched with no fault and no completion; r3 dispatched and faulted at `34.90` with `fp_ws_enter` as its last mod line; r4 dispatched nothing and faulted at its shutter instant.
- **Conclusion and its limits:**
  - The q78 first try is a strict improvement over E9239 (no overflow skip), and the dispatch is now 3/3 at capture-valid shutters (19.04, 19.34, 21.38) — consistent with E9238's m1.
  - The pipeline does not return; whether it is slow or blocked cannot be told from five log lines and no batch counters (the tramplog source logs entry and return only).
  - The 20-poll window is short of a ~30 s guest budget; r1/r2 may simply have been cut off, while r3's fault at 34.90 bounds the completion time.
  - No `fp_jpg`, modified JPEG, `mmap` record or reopen.
- **Next experiment:**
  1. **Batch-level visibility:** extend the marker source to log every `my0` batch (`fp_batch my0=…`) and the encode boundary, then run twice with a 60-poll window (settle 30) — that distinguishes "slow" from "blocked" and shows how many batches complete before the ~36 s line.
  2. If batches advance but the total exceeds the deadline, the frame-size lever (fewer MCU rows) is the arithmetic answer and needs the menu row-order discovery pass.
  3. If batches stop advancing (futex/pool wait), the E9230 inline experiment's result applies and the whole-class root-cause is the `nfc_event.c:319` deadline plus the guest's IPC state, not the mod.

provenance: agent=implementer model=opencode-go/deepseek-v4.1-flash#default
