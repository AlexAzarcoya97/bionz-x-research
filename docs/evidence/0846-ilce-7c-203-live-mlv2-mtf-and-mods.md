# E0846 — Physical ILCE-7C FW 2.03 Live Senser Entry, RAM-Only Mod Loader v2, MenuTouchFull Vptr Fix, and 9-Mod Validation

- **Date:** 2026-12-06
- **Area:** `mods`, `ilce-7c`, `mlv2`, `menu-touch-full`
- **Status:** `verified-physical` (physical Sony `ILCE-7C` FW `2.03`, `Sony CE Linux 8.2.7.6`)

## 1. Summary & Supersession of `E0844`

On a physical `ILCE-7C` FW `2.03` body configured for explicit **USB Connection = Mass Storage** (`054C:0D29`) with **native Windows WinUSB** (`libusb_package`, bypassing `usbipd` -> WSL `vhci_hcd`), `SonySenserAuthDevice.start()` + `authenticate()` **succeeded** and re-enumerated `054C:0336` (`Sony USB Device`) on the first attempt.

This supersedes the `E0844` claim that `ILCE-7C` FW `2.03` has no normal-mode Senser USB entry:
- Just like `ILCE-6400A` (`E0668`), `StartSenser` (`0x43, 1, 0x37ff, 0xd7aa`) returns `LIBUSB_ERROR_PIPE` (`-9`), which `SonySenserAuthDevice.start()` ignores, and the 3-round `authenticate()` bulk exchange succeeds on native Windows WinUSB when `054C:0D29` is entered cleanly in explicit Mass Storage mode (without `usbipd` or `switchToMsc()`).
- Running `054C:0D29 -> 054C:0336` in a child Python process so `054C:0336` opens in a fresh Windows `libusb` context, chunking `MLV2.TAR` (`645,120 B`) into 32 KiB `SET_FILE2` packets (`p000..p019`), and waiting 5s quietly after `usb_ready` before `auth.stop()` completed the full RAM-only `mlv2` install and mod upload in **43.8s**.

## 2. Live Camera Receipt (`mlv2` RAM-Only Install)

Observed verbatim from `/tmp_bt/mlv2/receipt` on the physical `ILCE-7C` FW `2.03`:

```text
A7M3_RAM_LAUNCH_START pid=792 kit=/tmp_bt/kit
A7M3_RAM_PRE preload=absent setting_manifest=16cf5ddb0242880144bbd57dce37945dcb249f1dbf79949549410d579624d71a
A7M3_RAM_READY im_pid=162
A7M3_RAM_USB_WAIT
card.tar: OK
TARGET /proc/162 view_bias=00cba000 testcmd_bias=fe9ac000
STATE hooks=stock v1_build=-1 shim=zero
MLV2_RESULT=0 changed=0
TARGET /proc/162 view_bias=00cba000 testcmd_bias=fe9ac000
FREEZE threads=193
STATE hooks=stock v1_build=-1 shim=zero
INSTALLED shim=0400e800..0400ec4c hooks=0400eb5d,0400ebad,0400ebbd
RESUME count=193 result=0
MLV2_RESULT=0 changed=1
TARGET /proc/162 view_bias=00cba000 testcmd_bias=fe9ac000
STATE hooks=v2 v1_build=-1 shim=shim
MLV2_RESULT=0 changed=0
A7M3_RAM_INSTALLED
A7M3_RAM_POST preload=absent ...
```

Key live observations:
- `im.elf` (`pid=162`) had `view_bias=0x00cba000`, `testcmd_bias=0xfe9ac000`, and **193** threads (all 193 froze and resumed cleanly, `RESUME count=193 result=0`; no kernel-resident thread hang).
- Releasing `054C:0336` immediately after `usb_ready` raced with `guard`'s `after_count != tid_count` check (`MLV2_RESULT=-95 freeze`, clean rollback `RESUME count=171 result=0`); waiting 5s quietly before `auth.stop()` eliminated the race.
- `SubmenuTest.mod` (`--hook 0x33000100`) is a Unicorn-only test fixture whose unmapped hook target crashes `im.elf` on physical hardware and must not be staged on real cameras.

## 3. `MenuTouchFull.mod` (`TARGET_A7C_203`) Root Cause & Physical Verification

On the first live test, `MenuTouchFull.mod` toggled `ON` cleanly (all 3 hooks matched stock prologues) but ignored all menu touches in both Stills and Video mode.

Inspection of unpacked `ILCE-7C` FW `2.03` `viewUnified2.so` (`236532d4...`) revealed that `MT_VT_MENU_TAB` (`0x16158548`) and `MT_VT_VIEW_SETTING` (`0x160fb578`) in `mods/menu_touch_full/menu_touch_full.c` were both off by `+8` bytes vs the actual vptrs:
- `PAS_MenuListTab` vptr: `0x155e6000 + 0x00b72540 = 0x16158540` (`[0x0, typeinfo 0xb72700, vfunc0 0x7ff629, vfunc1 0x7ff735]`)
- `ViewSettingMenu` vptr: `0x155e6000 + 0x00b15570 = 0x160fb570` (`[0x0, typeinfo 0xb15764]`)

Fix applied in `mods/menu_touch_full/menu_touch_full.c`:
1. Corrected `MT_VT_MENU_TAB` to `0x16158540u` and `MT_VT_VIEW_SETTING` to `0x160fb570u`.
2. Enabled the `CmnViewSettingNode` subclass vtable range check and popup outside-tap close for `TARGET_A7C_203` (matching `TARGET_ILCE7M3`).
3. Rebuilt `mods/ilce_7c_203/MenuTouchFull.mod` (`3,868 B`, `3,452 B` code, 3 hooks, SHA-256 `28d61a1979288804a3b0ec37769dafd0d71bd8416f0b9ea3b3bbed05d7eedfc9`) and verified in Unicorn (`ALL MTF v2 CHECKS PASSED` at `0x40000000` and `0x48123000`).

**Physical camera result:** After uploading the rebuilt `MenuTouchFull.mod`, menu touch navigation worked live on the physical `ILCE-7C` FW `2.03`, and all 8 companion mods (`ModsTabLook.mod`, `ActionTest.mod`, `RearLcd60fps.mod`, `MovieNR.mod`, `SLog3Ext.mod`, `BitrateBoost.mod`, `SilentShutterUnlock.mod`, `Cine422.mod`) loaded and toggled cleanly with zero `ERR` states.

## 4. Boundaries

- **`SET_FILE2` single-packet size cap:** On `ILCE-7C` FW `2.03`, `SET_FILE2` rejected `FilmSimulations.mod` (`93,416 B`) with status `0x1000001c` (while 32 KiB chunks succeeded cleanly). `FilmSimulations.mod` (`93,416 B`, `2e67a014...`) should be loaded from SD `/mods/` once `/tmp_bt/mlv2/sd-disabled` is cleared; physical on-camera `FilmSimulations.mod` verification remains open until loaded from SD.
- **Persistent state:** `preload=absent` throughout; `setting_manifest` changed during the second USB reconnect because Sony's own `im.elf` updated a normal `/setting` state file during USB session cycling.
