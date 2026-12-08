# A7M3 RAM Loader (Android)

This is a proposal: a native Android app that loads the ILCE-7M3 **firmware 4.04** USB-to-RAM pack from a
phone over USB-OTG. It needs no PC, SD card or Zadig. It ports `execute_ram_launch` from
`tools/research/run_a7m3_ram_test.py` and the Senser/Jiritsu protocol (E0811) to `UsbDeviceConnection`.

- Kotlin, framework widgets only (no AndroidX, no Flutter). minSdk 29, target 35.
- One screen:
  - camera status;
  - Step 1 (authenticate at `054C:0C02`, then switch to service mode `054C:0336`);
  - Step 2 (stream `MLV2.TAR` in 20,480 B chunks, read the receipt);
  - a technical log with copy.
- Android asks for USB permission twice, because `0C02` and `0336` are different devices.
- Before sending, the app checks the SHA-256 of both assets against `PIN_LIBJIT` / `PIN_MLV2` in
  `RamLoadController.kt`.

**No APK and no camera binaries are published.** Build them yourself.

## Build

1. Build the pack (see `mods/ilce_7m3/pack_v4/README.md`):
   ```bash
   python mods/ilce_7m3/pack_v4/build_pack_v4.py --v3 <v3 tester pack dir> --out /tmp/a7m3-v4
   ```
2. Copy `MLV2.TAR`, `libJit.so` and `manifest.json` into `app/src/main/assets/` (git-ignored).
3. If you used `--mtf` or changed a mod, put the printed pins in `PIN_LIBJIT` / `PIN_MLV2`. The defaults match
   the build without `--mtf`.
4. Open this folder in Android Studio, or build with Gradle 8.9 and JDK 17. Only `gradle-wrapper.properties`
   is committed, so first run `gradle wrapper` with a local Gradle, or let Android Studio create the wrapper:
   ```bash
   gradle wrapper && ./gradlew assembleDebug
   ```
   The APK is `app/build/outputs/apk/debug/app-debug.apk`.

## Use

1. On the camera: firmware 4.04, **USB Connection → Mass Storage**, Bluetooth OFF.
2. Connect the phone with a USB-OTG cable, open the app, press **Load**, and allow USB.
3. When the camera re-enumerates in service mode, allow USB again and press **Continue**.
4. After the receipt, unplug and open **MENU → Mods**.

Everything stays in RAM. Pulling the battery returns the camera to stock.

## Status

- [O] On the owner's ILCE-7M3 the app loaded a v3-based pack and the Mods tab appeared (E0867).
- [O] The owner also loaded the v4 pack with the app.
  - Confirmed: OFF/ON labels, colour-mod exclusivity, and the ERR 22 fix.
  - Open: movie mode (E0867).
