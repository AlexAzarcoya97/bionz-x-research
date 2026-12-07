# E0845: `MenuTouchFull` Video-Mode `ModelTouchPanel::setTouch` Hook, Mods-Tab Touch, & Left-Edge Back-Swipe

- **Date:** 2026-12-06
- **Area:** `mods`, `menu-touch-ui`, `ilce-7m3`, `ilce-7c`
- **Status:** `verified-physical` (`ILCE-7M3` FW `4.04` Video-mode menu touch, Mods-tab row touch, and sub-screen/popup back-swipe) + `verified-offline` (`ILCE-7M3` & `ILCE-7C` FW `2.03` Unicorn + `ci_check 6/6`)

## 1. Root Cause & Firmware Sites

In [E0843](0843-ilce-7m3-404-real-body-mlv2-and-mods-validation.md), `MenuTouchFull.mod` worked in Stills mode on `ILCE-7M3` FW `4.04` but `mt_full_release` (`0x068a6dd8`) was never called in Video mode.

Disassembly of `libObj.so` (`a7m3-404` and `a7c-203`) traced the upstream touch gate to `ModelTouchPanel::setTouch(this, enable, mask)`, which sends `MWF::ObjMsg(0x3400, 0x2032)` (`AddParam(0x202c, enable)`, `AddParam(0x206c, mask)`) via `MWF::ObjIf::IssueCommandSync`:
- **`ILCE-7M3` FW `4.04`:** `libObj.so + 0x00730a44` (`0x069f0a44` in `reference_layout_ilce7m3.txt`), 12-byte prologue `2de9f04190b004af06460d46`, resume `0x069f0a51`.
- **`ILCE-7C` FW `2.03`:** `libObj.so + 0x00769544` (`0x06481544` in `reference_layout_ilce7c_203.txt`), identical 12-byte prologue `2de9f04190b004af06460d46`, resume `0x06481551`.

## 2. Changes in `mods/menu_touch_full/`

- **`ModelTouchPanel::setTouch` 3rd hook (`menu_touch_full.c`, `menu_touch_full_trampoline.S`, `build_mtf_v2_wsl.sh`, `test_mtf_v2_unicorn.py`):**
  - Captures `tp_obj` and `(enable, mask)` in `mt_full_state` (`640 B` for `TARGET_ILCE7M3` / `TARGET_A7C_203`), forces `enable = 1` (and `mask = mask ? mask : 1`) while `MenuTouchFull` is enabled, and restores the saved state in `mt_life(0)`.
- **Mods / My Menu tab row touch:**
  - When `tab_node` is not a standard `MT_VT_SETTING_NODE` (the `Mods` tab and `My Menu`), `handle_menu_touch` now hit-tests `MT_TAB_ROWS + r * MT_TAB_ROW_STRIDE` against `cur_row = rd32(menu, MT_TAB_ROW)` and sends `UP`/`DOWN`/`ENTER` key events (plus horizontal swipe paging).
- **Android-style left-edge back-swipe (`press_x <= 56`, `dx >= 48`, `|dx| > 2*|dy|`):**
  - Inside Sony popups (`handle_popup_touch`) and Sony sub-screens above `PAS_MenuListTab` (`rd8(menu, 0x21u) != 2u || inherited_mode(menu) > 2`), sends `MT_KEY_MENU_LO` to ascend one level back to the main menu GUI.
  - At top-level `PAS_MenuListTab`, left-edge swipes return early so they neither exit to Live View nor accidentally page left from **Mods** into **★ My Menu**.

## 3. Builds & Verification

- **Physical `ILCE-7M3` FW `4.04` (RAM-only `054C:0336` via 2-phase `auth.stop()` uploader, `29.5s` cold-boot end-to-end):**
  - Verified Video-mode menu touch, **Mods** tab row tap (enable/disable/submenu entry), and left-edge back-swipe ascending in the hierarchy; top-level left-edge swipe guard added afterwards to prevent stepping from **Mods** into **★ My Menu**.
- **Built & Unicorn-verified (`ALL MTF v2 CHECKS PASSED` at `0x40000000` and `0x48123000`):**
  - `mods/ilce_7m3/MenuTouchFull.mod`: `4,256 B` (`code_bytes=3,824`, `hooks=3`), SHA-256 `04ab7fbae7e0b0dc0863183b8f78ce1dfcfff89946b6750fed06a14fafb99032`.
  - `mods/ilce_7c_203/MenuTouchFull.mod`: `4,332 B` (`code_bytes=3,900`, `hooks=3`), SHA-256 `eb7bfa965e8b50809a26c966d94449d6315ad0e7cf97ae2bc8301ba346202b90`.
- **CI Guardrails:** `python -m tools.research.ci_check --summary` -> `PASS (6/6 checks passed)`.
