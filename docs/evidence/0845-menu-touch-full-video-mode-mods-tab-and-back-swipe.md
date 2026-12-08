# E0845: `MenuTouchFull` Video-Mode `ModelTouchPanel::setTouch` Hook, Mods-Tab Touch, & Async Tab-Bar Jumps

- **Date:** 2026-12-06
- **Area:** `mods`, `menu-touch-ui`, `ilce-7m3`, `ilce-7c`
- **Status:** `verified-physical` (`ILCE-7M3` FW `4.04` Video-mode menu touch, Mods-tab row touch, and async tab-bar jumps) + `verified-offline` (`ILCE-7M3` & `ILCE-7C` FW `2.03` Unicorn + `ci_check 6/6`)

## 1. Root Cause & Firmware Sites

In [E0843](0843-ilce-7m3-404-real-body-mlv2-and-mods-validation.md), `MenuTouchFull.mod` worked in Stills mode on `ILCE-7M3` FW `4.04` but `mt_full_release` (`0x068a6dd8`) was never called in Video mode.

Disassembly of `libObj.so` (`a7m3-404` and `a7c-203`) traced the upstream touch gate to `ModelTouchPanel::setTouch(this, enable, mask)`, which sends `MWF::ObjMsg(0x3400, 0x2032)` (`AddParam(0x202c, enable)`, `AddParam(0x206c, mask)`) via `MWF::ObjIf::IssueCommandSync`:
- **`ILCE-7M3` FW `4.04`:** `libObj.so + 0x00730a44` (`0x069f0a44` in `reference_layout_ilce7m3.txt`), 12-byte prologue `2de9f04190b004af06460d46`, resume `0x069f0a51`.
- **`ILCE-7C` FW `2.03`:** `libObj.so + 0x00769544` (`0x06481544` in `reference_layout_ilce7c_203.txt`), identical 12-byte prologue `2de9f04190b004af06460d46`, resume `0x06481551`.

## 2. Changes in `mods/menu_touch_full/`

- **`ModelTouchPanel::setTouch` 3rd hook (`menu_touch_full.c`, `menu_touch_full_trampoline.S`, `build_mtf_v2_wsl.sh`, `test_mtf_v2_unicorn.py`):**
  - Captures `tp_obj` and `(enable, mask)` in `mt_full_state` (`640 B` for `TARGET_ILCE7M3` / `TARGET_A7C_203`), forces `enable = 1` (and `mask = mask ? mask : 1`) while `MenuTouchFull` is enabled, and restores the saved state in `mt_life(0)`.
- **Mods / My Menu tab row touch:**
  - When `tab_node` is not a standard `MT_VT_SETTING_NODE` (the `Mods` tab and `My Menu`), `handle_menu_touch` hit-tests `MT_TAB_ROWS + r * MT_TAB_ROW_STRIDE` against `cur_row = rd32(menu, MT_TAB_ROW)` and sends `UP`/`DOWN`/`ENTER` key events (plus horizontal swipe paging).
- **Async tab-bar key jumps & generous tab hitbox (`y <= 64`):**
  - Under `MT_NAV_BY_KEYS`, tab taps now step up to the tab bar (`UP`), move directly across tabs (`LEFT`/`RIGHT`), and drop onto row 0 (`DOWN`), eliminating the cross-thread `set_selected_index` + `sync_refresh` fallback on **★ My Menu** / **Mods**.
  - Taps with `0 <= y <= 64` snap `y` to `32` when checking `MT_TAB_BOXES`.
  - *(An experimental left-edge back-swipe was tested on `ILCE-7M3` and removed because it did not reliably ascend sub-screens/popups.)*

## 3. Builds & Verification

- **Physical `ILCE-7M3` FW `4.04` (RAM-only `054C:0336` via 2-phase `auth.stop()` uploader, `29.5s` cold-boot end-to-end):**
  - Verified Video-mode menu touch, **Mods** tab row taps (enable/disable/submenu entry), and responsive single-tap tab-bar jumps into **Mods** / **★ My Menu**.
- **Built & Unicorn-verified (`ALL MTF v2 CHECKS PASSED` at `0x40000000` and `0x48123000`):**
  - `mods/ilce_7m3/MenuTouchFull.mod`: `3,872 B` (`code_bytes=3,456`, `hooks=3`), SHA-256 `f4fc74ec805ca87f0b7bdf2675f895ddeadd9933b83d33803012fd3e9f99ab13`.
  - `mods/ilce_7c_203/MenuTouchFull.mod`: `3,940 B` (`code_bytes=3,524`, `hooks=3`), SHA-256 `f9b68cdb0ce18c4958d83bddb49284d2b88ce7824c91fd5c16c9671ee768815b`.
- **CI Guardrails:** `python -m tools.research.ci_check --summary` -> `PASS (6/6 checks passed)`.
