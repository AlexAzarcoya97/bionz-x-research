# A7M3 RAM Loader (Android)

This is a proposal: a native Android app that loads the ILCE-7M3 **firmware 4.04** USB-to-RAM pack from a
phone over USB-OTG. It needs no PC, SD card or Zadig. It ports `execute_ram_launch` from
`tools/research/run_a7m3_ram_test.py` and the Senser/Jiritsu protocol (E0811) to `UsbDeviceConnection`.

- Kotlin, framework widgets only (no AndroidX, no Flutter). minSdk 29, target 35.
- The UI is a vintage rangefinder body drawn in code (`VintageDraw.kt`, `VintageViews.kt`,
  `LensTriggerView.kt`): a pilot LED for the USB mode, a viewfinder with the checklist and receipt status,
  the lens as the main button (its scale lights up per block), a Modules sheet read from `manifest.json`,
  and the technical log behind the gear key. No bitmap assets.
- `MainActivity` only uses the controller's public API, through `LoaderSession`, which survives rotation so a
  load is never cut by a configuration change. `LoaderStatus.kt` maps the controller's phases and error
  messages, and the receipt markers (`A7M3_RAM_INSTALLED`, `A7M3_RAM_PERSISTENT_CHANGED` / `A7M3_RAM_LOCKED`,
  `A7M3_RAM_*REFUSED`), to the screen's states. A persistent-state change is shown as a red warning.
- Strings are English in `values/` and Spanish in `values-es/`; the phone's language picks one.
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
2. Connect the phone with a USB-OTG cable, open the app, press the lens (**INJECT**), and allow USB.
3. When the camera re-enumerates in service mode, allow USB again and press the lens (**CONTINUE**).
4. After the receipt, unplug and open **MENU → Mods**.

Everything stays in RAM. Pulling the battery returns the camera to stock.

## Status

- [O] On the owner's ILCE-7M3 the app loaded a v3-based pack and the Mods tab appeared (E0867).
- [O] The owner also loaded the v4 pack with the app.
  - Confirmed: OFF/ON labels, colour-mod exclusivity, and the ERR 22 fix.
  - Open: movie mode (E0867).
