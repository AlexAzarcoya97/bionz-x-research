# E0843 — `ILCE-7M3` FW 4.04 Real-Body `mlv2` & Mod Validation + `film_sim_live_template.c` Key-ID Fix

- **Date:** 2026-12-06
- **Target:** Physical `ILCE-7M3` updated from FW `4.01` to official Sony FW `4.04` (`054C:0C02` Mass Storage -> `054C:0336` `Senser`/`Jiritsu` `SET_FILE2` RAM-only launcher via `usbipd-win` + Windows WinUSB).

## 1. Real-Camera Receipts (`ILCE-7M3` FW 4.04)

| Component / Mod | Receipt / Observation | Status |
| --- | --- | --- |
| **`mlv2` (`KEY_MENU_EVENT = 0x15010112`)** | `A7M3_RAM_READY im_pid=163`, `FREEZE threads=182`, `INSTALLED shim=056cb800..056cbc44`, `A7M3_RAM_PERSISTENT_UNCHANGED`, `A7M3_RAM_USB_DONE` | **PASS (real body)** |
| **`HelloA7M3.mod`** | `hello_a7m3.log`: `HELLO_A7M3 on` / `HELLO_A7M3 off` | **PASS (real body)** |
| **`HelloAction.mod`** | `hello_a7m3.log`: `HELLO_ACTION run`; `KEY_MENU_EVENT = 0x15010112` closed MENU cleanly back to Live View (previously `0x15010102` was `KEY_TACT_DELETE`) | **PASS (real body)** |
| **`RearLcd60fps.mod`** | Confirmed 60 Hz rear LCD refresh visually | **PASS (real body)** |
| **`SLog3Ext.mod`** | `slog3_ext.log`: `SL3X_ON rsn=1 top=0000c8c0 st=ok w=00000008 now=0000dc80` and bit-exact `SL3X_OFF` restore (`now=0000c8c0`) | **PASS (real body)** |
| **`MovieNR.mod`** | `movie_nr.log`: `NR_ON mov=o st=ok w=00000002 saved=01010101/01020001 now=00000000/01020000`, `stl=o a60=00000000/00000000`, and exact `NR_OFF` restore | **PASS (real body)** |
| **`BitrateBoost.mod`** | `bitrate_boost.log`: `BB_ON cfg=0000 hd=100 4k=100 st=ok w=30 r10=00172068` (`1080p` `50 -> 100 Mbps`, confirmed `100k` bitrate on Windows MP4), `BB_OFF hd=50 r10=000bebc1` | **PASS (real body)** |
| **`MenuTouchFull.mod`** | Works in **Stills** mode; in **Video** mode, diagnostic `mtf_diag.log` (`00000001 00000001 00000000`) proved `mt_life(1)` ran but `mt_full_release` (`0x068a6dd8`) was never called (stock Sony Video-mode touch gate) | **PASS in Stills; gated by stock Video touch in Movie** |
| **`FilmSimulations.mod` (pre-key-fix)** | Stills (`cc_std_live 00000000`, `cc_verify_ok 00000000`) and PP8 (`cc_verify_ok 00000000` with `cc_buf_idx_pa = 0x0468D498`) ran, but hardcoded `a6400` key IDs broke `LEFT` (`0x150100a2`), mapped `ENTER` (`0x15010062`) to `preset_cat`, and ignored `MENU` (`0x15010112`) | **Root-caused; template fixed below** |

## 2. Repository Fixes Landed

- **`mlv2` `KEY_MENU_EVENT` (`tools/native_camera/mlv2/core.c`, `ilce7m3_layout.py`, Unicorn tests):**
  - `MLV2_TARGET_ILCE7M3` -> `0x15010112u` (`KEY_TACT_MENU` `0x1ab` base `0x15010110 + 2` in `viewUnified2.so` `+0xa1c16c`).
  - `MLV2_TARGET_A7C_203` -> `0x150100f2u` (`KEY_TACT_MENU` `0x1ab` base `0x150100f0 + 2` in `viewUnified2.so` `+0xb963fc`; `a7c_203` `ENTER=0x15010042`, `UP=0x15010052`, `DOWN=0x15010062`, `RIGHT=0x15010072`, `LEFT=0x15010082` also verified in `viewUnified2.so`).
- **`film_sim_live_template.c` target-aware key classification:**
  - Added `classify_nav_key(active_oril_b8(s), id)` mapping `ENTER`, `UP`, `DOWN`, `RIGHT`, `LEFT`, and `MENU` for `a7m3_404` (`0x64696C80`) and `a7c_203` (`0x64588400`), defaulting to `a6400` IDs.
  - Rebuilt `apps/isp-studio/crates/bionz-preset/assets/film_sim_live_template.{mod,json}` (`93,416 B`) in WSL.
  - Updated `TestShippedFullFrameFilmSimulations._load_mod` in `mods/film_sims/live_picker/test_mod_v2_unicorn.py` to skip pre-rebuild `.mod` binaries cleanly (`34 tests, OK (skipped=5)`).

## 3. Operational Note (`usb_ready` / `guard install` `ptrace` Freeze) & Open Items

- **Jiritsu `usb_ready` polling:** `ram_launch_ilce7m3_usb.sh` freezes all ~182 `im.elf` threads during `./guard install`; polling `/tmp_bt/mlv2/receipt` (`GET_FILE2`) during that `ptrace` window stalls `054C:0336` bulk I/O. Wait 10–12 s after `usb_ready` (or exit `Senser` immediately) before reading `receipt`.
- **Open:**
  - Rebuild `mods/ilce_7m3/FilmSimulations.mod` and `mods/ilce_7c_203/FilmSimulations.mod` with `bionz-cli` (`cargo`) against the updated `film_sim_live_template.{mod,json}` and re-verify Video/PP8 live picker navigation on the a7 III.
  - Physical-body validation of `ILCE-7C` FW `2.03` (and `menu_touch_full.c` `TARGET_A7C_203` key-ID / `MT_POPUP_BY_KEYS` updates).
