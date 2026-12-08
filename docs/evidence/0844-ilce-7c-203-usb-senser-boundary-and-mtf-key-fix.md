# E0844: ILCE-7C FW 2.03 Normal-Mode `StartSenser` Boundary & `MenuTouchFull` Key-ID Fix

- **Date:** 2026-12-06
- **Area:** `mods`, `ilce-7c`, `mlv2`, `usb`
- **Status:** `verified-physical-boundary` (USB observations on physical `ILCE-7C` FW `2.03`) + `verified-offline` (`MenuTouchFull.mod` Unicorn + `ci_check 6/6`)

## 1. Physical `ILCE-7C` FW 2.03 Normal-Mode USB `StartSenser` Observations

Tested on a physical `ILCE-7C` body after updating to official FW `2.03` (`Update_ILCE7CV203.exe`):

1. **Mass Storage (`054C:0D29`, attached to WSL `Ubuntu-24.04` via `usbipd-win` v5.3.0):**
   - Read-only SCSI INQUIRY (`0x12`) without `MscDevice.reset()` / `set_configuration()` returned `Sony DSC 1.00` (`USBS` status `0`).
   - `SonyMscExtCmdDevice` + `SonyUpdaterCamera` (`init()`, `getFirmwareVersion()`) returned `('2.03', '0.00')`.
   - `StartSenser` control transfer (`dev.ctrl_transfer(0x43, 1, 0x37ff, 0xd7aa, None, 3000)`) **stalled** (`usb.core.USBError: [Errno 32] Pipe error`). Calling `MscDevice.reset()` or writing raw 516-byte Senser auth packets to `054C:0D29` bulk-OUT `0x02` wedges the USB endpoint (`Errno 5` / `Errno 110`).
2. **PC Remote (`054C:0D2B`, `libusbk` on Windows via `libusb_package` / `pyusb`):**
   - `StartSenser` control transfer (`dev.ctrl_transfer(0x43, 1, 0x37ff, 0xd7aa, None, 3000)`) **stalled** (`usb.core.USBError: [Errno 32] Pipe error`).
3. **MTP (`054C:0D2A`):**
   - `usbipd attach` failed with `Device busy (exported)` (Windows WPD holding the interface; `usbipd bind --force` requires a host reboot to take effect). Not tested.

**Boundary:** Unlike `ILCE-7M3` FW `4.04` ([E0843](0843-ilce-7m3-404-real-body-mlv2-and-mods-validation.md)), `ILCE-7C` FW `2.03` does not accept normal-mode `StartSenser` (`0x43, 1, 0x37ff, 0xd7aa`) in Mass Storage (`054C:0D29`) or PC Remote (`054C:0D2B`). (The `054C:0336` device observed during `Update_ILCE7CV203.exe` is entered after the updater resets the camera out of normal OS mode.) This matches `bootstrap_mode="sd_boot_only"` in `src/a6400/targets/usb_debugger_compat.py`.

## 2. `MenuTouchFull.mod` (`TARGET_A7C_203`) Key-ID & Nav/Popup Fix

`TARGET_A7C_203` in `mods/menu_touch_full/menu_touch_full.c` previously fell through to the default `ILCE-6400` key IDs (`MT_KEY_ENTER_LO=0x0052`, `MT_KEY_MENU_LO=0x0102`) and omitted `MT_POPUP_BY_KEYS` / `MT_NAV_BY_KEYS`.

Updated `TARGET_A7C_203` with the verified `ILCE-7C` FW `2.03` `viewUnified2.so` key-event low halfwords (`press = base + 2`):
- `MT_KEY_ENTER_LO = 0x0042u`, `MT_KEY_UP_LO = 0x0052u`, `MT_KEY_DOWN_LO = 0x0062u`, `MT_KEY_RIGHT_LO = 0x0072u`, `MT_KEY_LEFT_LO = 0x0082u`, `MT_KEY_MENU_LO = 0x00f2u`
- `MT_POPUP_BY_KEYS = 1`, `MT_NAV_BY_KEYS = 1`

Rebuilt and verified offline:
- `bash mods/menu_touch_full/build_mtf_v2_wsl.sh /tmp/mtf-a7c203 --target ilce_7c_203` -> `mods/ilce_7c_203/MenuTouchFull.mod` (`3,876 B`, `code_bytes=3,488`, SHA-256 `03683c54fdf9cd3f2f91137f667727d8e2fab08c3d906d5d53c76149b5a99fb6`).
- `python mods/menu_touch_full/test_mtf_v2_unicorn.py artifacts/tests/mtf-a7c203 --target ilce_7c_203` -> `ALL MTF v2 CHECKS PASSED` at `0x40000000` and `0x48123000`.
- `python -m tools.research.ci_check --summary` -> `PASS (6/6 checks passed)` (`1523` Python files, `179` guardrail tests).

*Note:* `mods/ilce_7c_203/FilmSimulations.mod` still requires a Rust `bionz-cli` / `cargo` rebuild on macOS to pick up the `film_sim_live_template.c` nav-key update from [E0843](0843-ilce-7m3-404-real-body-mlv2-and-mods-validation.md).
