# E9278 — QM-4 confirmation: the nfc-rfdet-idle option removes the ~36 s `nfc_event.c:319` deadline (control faults, treated runs do not) and the full FilmPost encode logs `fp_jpg` with a 620,589 → 584,455 B re-encode

- **ID:** E9278
- **Date:** 2026-11-30
- **Claim:**
  1. **The option is the variable, with a same-build control.** On the merged overlay rebuilt to `qemu-system-arm` `33,639,656 B`, SHA-256 `3c9bff6e3e96e3c526b5c85398c40760e5ca17f6ff83d2efe669328fa2daa55b`, a stock boot **without** `NFC_RFDET_IDLE` (c0, settle 24, 30×2 s polls) faults with the established `nfc_rsrc_event_` `__bug` at `36.219241` s guest and captures nothing. The three stock runs **with** `NFC_RFDET_IDLE=1` (s1-s3, settle 24/26/28) show **no fault at all** (`fault.monitor: false` in every receipt).
  2. **The full auto-on mod re-encodes with no fault.** Five loader+auto-on runs with the option on (m1-m5, `FilmPost_ilce6400_8257_q78.mod` `a0b0bac3…`, 30×2 s polls): three dispatched (`fp_ws_enter`) and logged 56 batches plus `fp_skip ovfl 0009782d:00378000` — the single-pass quality-78 build still overflows the 3,780,000 B destination budget, so it skips and the original writes the 819,200 B file; two no-dispatched. **No fault in any of the five.**
  3. **The production three-try ladder completes.** With the plain auto mod (`FilmPost_ilce6400_8257_auto.mod`, `e0b8d481…`, flags `0x2C`, two hooks, 40×2 s polls), u2 (settle 34) fired at `21.337583` s guest and logged:
     `fp_jpg #0001 wh=1770x0fa0 sz=0009782d->0008eb07 mm=00378000 cfg=0000 nw=3 sl=1 ms=00a611 sig=4d57,ffdb,ffd8`
     — 6000x4000, **620,589 → 584,455 B** after **three passes**, peak mmap 3,637,248 B, at poll 37 (`/proc/uptime` 64.54 s guest), **no fault**. The exported `DCIM/100MSDCF/DSC00001.JPG` decodes at `6000x4000` (`c289e7df…`) and `verify_photo` returns "new decodable JPEG".
  4. **u1/u3 are the known reliability modes, not the deadline.** u1 (settle 32) and u3 (settle 33) captured nothing and dispatched nothing; no fault occurred in either. This matches the 50 % no-dispatch mode (E9270/E9273) and is a separate open item.
  5. **The size test is met in the log, not on disk.** The written file is 819,200 B because the stock writer allocates the fixed 800 KiB slot; the mod's own `fp_jpg` line carries the authoritative sizes (620,589 → 584,455) and the decode confirms the frame.
  6. **Cross-reference:** E9277 reached the same conclusion independently (1 of 3 attempts, `ms=00a60e`, JPEG `8aabdc43…`) and added the 2d movie clip; this record adds the same-build control (c0), the q78 single-pass overflow result, and a second `fp_jpg` receipt (`ms=00a611`, JPEG `c289e7df…`).
- **Status:** QM-4 / BM-4.2 are satisfied for **two** offline QEMU captures (E9277's and this one) and **not** as a rate: dispatch reliability (2 of 5 here) and the q78 single-pass overflow remain open.
- **Firmware hash / configuration:**
  - `emulators/qemu-a6400/data/av-cam.bin`, `16,674,456 B`, `90d515cf…`; E0785 media env + native `ulogio` + `norandmaps`; `QM4_READY_MODE=none`; stock runs `QM4_STOCK=1` (no loader, no mod).
  - QEMU `3c9bff6e…` (merged overlay with `nfc-rfdet-idle`); guard `7fbeb06a…`; core FNV `0x7f740492`.
- **Source / receipts (git-ignored `artifacts/tests/qemu-cp38/`):** `matrix.py`, `matrix2.py`, `matrix3.py`, `matrix.log`, `matrix2.log`, `matrix3.log`; runs `c0/`, `s1-s3/`, `m1-m5/`, `t1/`, `u1-u3/` with `receipt.json`, `readiness.json`, `polls.json`, `film_post_poll_*.log`, `run1/serial.log`, `export_after/`.
- **Method:** rebuild from the merged overlay (`setup-qemu.sh` + `ninja qemu-system-arm`); `test_qemu_nfc_rfdet_idle.py` 4/4 OK; qtest default read of P0 data `0xF2910010` = `0x2c9a` (bit 6 clear) without the option; then the runs above.
- **Observation:**
  - c0's serial: `kernel BUG at …/nfc_event.c:319`, PC `__bug+0x24`, monitor up at `36.219241`; every s/m/u receipt has `fault.monitor: false` and no `__bug`.
  - u2's mod log: `fp_on cfg=0000` … `fp_jpg #0001 wh=1770x0fa0 sz=0009782d->0008eb07 mm=00378000 cfg=0000 nw=3 sl=1 ms=00a611 sig=4d57,ffdb,ffd8`.
  - q78 runs: 56 `fp_batch` lines then `fp_skip ovfl 0009782d:00378000` then `fp_ws_after_process`.
- **Conclusion and its limits:**
  - The deadline is gone when the option is on; the control proves the option is the variable on this build.
  - The encode completes only with the three-try ladder; the diagnostic single-pass/q78 build overflows and skips, so E9271/E9272's lever is not a production path.
  - Dispatch reliability (3/5 for q78, 1/3 for the auto mod) is unchanged by the fix and remains the next open item.
  - Two independent `fp_jpg` receipts now exist (E9277, E9278) with different `ms` and JPEG hashes.
- **Next experiment:** (1) dispatch reliability (menu open/close before the shutter, hook-site read at shutter time); (2) if a smaller output is wanted, use the ladder (three passes) rather than the single-pass flag; (3) BM-2.2's flush-ordering probe on the now-stable guest.

provenance: agent=implementer model=opencode-go/deepseek-v4.1-flash#default
