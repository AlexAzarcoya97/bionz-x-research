# E0828 — ILCE-7RM4A 1.13 in QEMU: one-switch `RECIPE=ilce_7rm4a`, and Mod Loader v2 target `ilce_7rm4a` with a Mods tab in the emulator

Date: 2026-12-04. Offline only: QEMU on a Linux host, boot inputs built from the public 1.13
updater (E0812), static analysis of the 1.13 files, and Unicorn. The updater was read as data and
never executed. No camera was involved. Firmware files are not in the repository.

Labels: [C] confirmed by a run receipt, a log, or the 1.13 binaries; [I] inference.

## 0. Short answer

1. **[C] `RECIPE=ilce_7rm4a` replaces the ILCE-7RM4A switch list.** `run.sh` sets every option that
   E0812–E0827 found necessary for boot, both card slots, stills, movie and playback, unless the
   caller has already set it. Two runs (rc1, rc2) used only this switch and the E0825 build. Each one,
   in a single session:
   - took a JPEG (`DSC00001.JPG`, 9504 × 6336);
   - recorded a clip (`C0001.MP4`, 1920 × 1080, 60 video packets, decoded by `ffmpeg` with no error),
     with `C0001M01.XML` and `THMBNL/C0001T01.JPG`;
   - showed both in playback;
   - logged no kernel Oops.
2. **[C] Mod Loader v2 has a target `ilce_7rm4a`** (`build_wsl.sh --target ilce_7rm4a`,
   `-DMLV2_TARGET_ILCE7RM4A`). The 1.13 `viewUnified2.so` carries the ILCE-6400 menu code, not the
   ILCE-7M3 4.04 code of the ILCE-7RM3A, so the port uses the ILCE-6400 members, trampolines and
   original bytes, at addresses read from 1.13.
3. **[C] In QEMU the loader installs and the Mods tab works.** On `sony-a7rm4a` with the recipe, the
   guard installed the shim and core, the core loaded three mods, and the menu showed a Mods tab with
   them. A toggle changed ON → OFF → ON, an action item closed the menu, and the
   `Hello Options` submenu opened (sec. 3).
4. **[C] The guard leaves one 1.13 thread out of its freeze.** im.elf's `psm_dig_level_m` thread
   runs only in the kernel (`accel.ko`). After any signal it retries an interrupted receive with
   `msleep()` forever, so a `PTRACE_ATTACH` SIGSTOP never stops it and the guard's blocking
   `waitpid()` never returned. For this target the guard does not attach to it (sec. 2.3).

## 1. One switch: `RECIPE=ilce_7rm4a`

`run.sh` gains a recipe block before its other checks. It refuses unless the inputs'
`manifest.json` names body `ilce_7rm4a`. For each variable it sets a default only when the caller has
not set it (`${VAR+x}`), so an explicit value, even an empty one, wins. The values:

| group | variables (source record) |
| --- | --- |
| machine | `MACHINE_NAME=sony-a7rm4a`, `SUBMICRO_FRAMES=<inputs>/submicro-frames-powered.bin` with the hash from `manifest.json`, `SUBMICRO_PAGE=""`, `ULOGIO=""` (E0812–E0820) |
| boot | `CRCDC_MODEL`, `PCIE_LINKUP`, `DFE_DDR_READY`, `DFE_DDR_LP`, `PCIE_ROOTPORT`, `REAR_CONTROLS`, `CLKRST_MODEL`, `IDT_CAM=<inputs>/idt_cam.bin` (E0812–E0820) |
| cards | `PCIE_CARD_READER=1`, `PCIE_CARD_READER_DEVICE=0x8750+0x8751`, `-global sd-card.speed-class=10` (E0821, E0823) |
| stills | `STILL_CAPTURE`, `FE_DMAC_POLL`, `ZMA1_STARTUP`, `ZMA1_JPEG_FILL`, `ZMA1_JPEG_DECODE`, `CAIF_CAPTURE_SYNC`, `-global cxd90045-campig.iif1-model=on` (E0820–E0822) |
| live view | `LIVEVIEW_SOURCE=bars`, `EVSEL_LATE_US=500` (E0820, E0825) |
| movie | `MOVIE_CODEC_HLE`, `CODEC_LIMITS`, `PL330_DMA`, `AUDIO_IO`, `EMOUNT_LENS=fe50f18` (E0823, E0827) |
| playback | `NFC_RFDET_IDLE=1` (E0821) |

`PCIE_SD0` and `PCIE_SD1` put a card image in slot 1 or 2 at start (qcow2 by extension, raw
otherwise). Without them both slots start empty, for QMP `blockdev-change-medium` as before. `-icount`
stays the default (`QEMU_EXTRA`).

`tests/test_qemu_recipe_ilce7rm4a.py` (7 tests) runs `run.sh` with a stub QEMU. It checks the
arguments, that a caller's value wins, the card drives, and the refusal for another body.

Runs rc1 and rc2 (E0825 build, `RECIPE=ilce_7rm4a`, card at start, the E0823 wall-clock plan:
first boot, JPEG, 10 s movie, playback forward and back) both produced the card contents of
sec. 0 item 1. JPEG sizes were 1,589,825 B and 1,540,673 B (the bars source varies per run, as in
E0823). The clips are 8,392,146 B each.

## 2. Mod Loader v2 target `ilce_7rm4a`

### 2.1 The 1.13 menu code is the ILCE-6400 one

[C] Libraries read: `viewUnified2.so` `d838dd8d…`, `libObj.so` `a73444c6…`, `libtestcmd.so`
`338f7ad0…`, `im.elf` `428ba173…`, `CautionConfig.so` `9951548a…`. Full hashes and every address
are in `tools/native_camera/mlv2/ilce7rm4a_layout.py`, which checks them against the files.

- Every ILCE-6400 hook signal occurs exactly once in the 1.13 `viewUnified2.so`. The ILCE-7M3 4.04
  row-draw prologue (frame `0x5c/0x10`) occurs once too, but in `PAS_ExtFlashMenuListTab`
  (`0x6DA348`), not in the menu the loader hooks.
- The four functions the loader hooks or calls are instruction-identical to the ILCE-6400 2.00
  ones, immediates included, apart from call targets. These are `initMenuDataForList` (`set_root`
  `0x6E22E4`), the `PAS_MenuListTab` row draw (`refresh` `0x6E2728`, frame `0x6c/0x18`, menu in
  `r4`), `openLevel2Popup` (`open_item` `0x6E2CEC`) and the menu refresh (`0x6E2DB8`).
  `openLevel2Popup` reaches two imports with `blx` where the ILCE-6400 uses `bl`.
- The menu refresh calls the row draw from the same place as on the ILCE-6400. The 73
  `CmnViewSettingNode` base methods in `CautionConfig.so` are identical. The menu and row members are
  therefore the ILCE-6400 ones.
- Other sites: `SET_TEXT` `0x175E30`, `SET_MODE` `0x17CB0C`, tab rectangle slot 6 at `0x8DFB84` and
  `0x8DFC04` (each 48-byte prefix occurs exactly twice), the V1 anchor `.bss` `0xC3691C`. The `libObj`
  sites are `operator new` (ARM half of the PLT stub, `+0x109CB0`), `Event::Event` `+0x8ACC2D`,
  `EventManager::push` `+0x8AE1D9` and `g_pEvtMgr` `+0x1471148`. The shim goes in the
  `libtestcmd.so` cave at `+0x2800`, as on the ILCE-6400. The RX segment ends at `0x203C`, so the
  cave lies past it, in the zero tail of the last RX page.

### 2.2 Code changes

- `mlv2.h`, `mlv2_trampoline.S`, `mlv2_guard.c`, `core.c`: an `MLV2_TARGET_ILCE7RM4A` branch with
  the 1.13 offsets. Reference bases are the ILCE-6400 ones; the guard and the core relocate from
  `/proc/<pid>/maps`. The guard's original bytes and the trampolines' replays are the ILCE-6400 ones.
- `build_wsl.sh`, `package.py`: target `ilce_7rm4a` (no v1 build, no SD companion yet). CI builds it
  and checks its sizes.
- `tests/test_mlv2_target_wiring.py`: the target is in every per-body and shared set.
  `tests/test_mlv2_ilce7rm4a_layout.py`: 15 tests that check `ilce7rm4a_layout.py` against the 1.13
  files (skipped without them).
- The seven other targets build byte-identical (`core.bin`, `shim.bin`, `mlv2.req`, guard), compared
  before and after this change.

### 2.3 The guard and `psm_dig_level_m`

[C] The first QEMU installs (md1x–md3x) hung in the freeze. `guard check` passed, but `install`
never printed `FREEZE`. A probe of im.elf's threads during the hang found:

- 85 threads in `t` (`ptrace_stop`); the rest not yet attached;
- thread 405 `psm_dig_level_m` in `D`, `wchan` `msleep`. Before the install it was in `S`,
  `wchan` `osal_rcv_msg_tmo`.

[C] The thread never runs in user space: its `/proc/…/stat` shows 1 minor fault and 0 user time.
`accel.ko` (`psm_acc_async_thread` and its helpers) has the loop that explains the hang. A receive
with an infinite timeout (`osal_rcv_msg_tmo(…, -1)`) that fails with either of two codes is retried
after `msleep(5)`, up to 1000 times. Then the driver sends an error message and goes back to
receiving. While a signal is pending, the receive fails at once, so the thread never returns to user
space to take the signal.

A first fix attached to every thread first and collected the stops with a bound (md4x–md6x). It
showed that `psm_dig_level_m` stays in this loop indefinitely: it was still in `D`/`msleep` 76 s
(guest) later, across five attempts. It never stops, and once it has the SIGSTOP it cannot be
detached.

The fix for this target is not to touch the thread. The thread never runs `viewUnified2.so` or
`libtestcmd.so` code, which is what the freeze protects. Under `MLV2_TARGET_ILCE7RM4A` the guard
defines `MLV2_FREEZE_SKIP_COMM "psm_dig_level_m"`. Its thread enumeration then leaves out a thread
with that `comm` (read from `/proc/<pid>/task/<tid>/comm`) and prints `FREEZE skip=<n>`. The rest
of the freeze protocol (attach and stop one thread at a time, compare the thread list before and
after, check PCs) is unchanged. Other targets do not define the macro, and their guards are
byte-identical.

### 2.4 Offline checks

- **`tools/native_camera/mlv2/test_mlv2_ilce7rm4a_unicorn.py`** (shim and core on the real 1.13
  hook sites): 39/39. It covers:
  - the Mods tab inserted as the seventh root child, with its title and the sixth tab's icon;
  - a toggle mod ON and OFF, with its hook written and restored;
  - an action that posts MENU through the 1.13 `libObj` (`operator new`, `Event::Event`,
    `EventManager::push`) and then shows `Active`;
  - a submenu entered through the native menu refresh `0x6E2DB8`, with its options and Back;
  - a bad core hash and a bad mod hash refused, and the SD-disabled path restoring the stock menu.
- **`tools/native_camera/mlv2/test_mlv2_ilce7rm4a_guard_unicorn.py`** (the gcc guard against the
  1.13 libraries): 22/22. It covers:
  - check, install, the bytes written at each site, relocation, and a second install as a no-op;
  - a changed byte at each site, a non-zero slot 6, and a ZV-E10 refresh prologue, each refused with
    nothing written;
  - a corrupted request refused;
  - the ILCE-7RM3A guard refusing the 1.13 libraries;
  - a `psm_dig_level_m` thread that would hang any blocking wait: it is never ptraced, and the
    install completes.

## 3. Mod Loader v2 in QEMU on `sony-a7rm4a`

All runs used the E0825 build, `RECIPE=ilce_7rm4a` and `-icount`. `SETTING_FILES` staged the
guard, request, `core.bin` and the three demo mods (`HelloA7M3.mod`, `HelloAction.mod`,
`HelloOptions.mod`) in `/setting`. From the serial console they were copied to a tmpfs at `/tmp_bt`,
after which `mlv2_guard check` and `mlv2_guard install` ran on the shooting screen.

[C] Run md7x, serial:

```
TARGET /proc/157 view_bias=fe576000 testcmd_bias=03780000
FREEZE skip=1 comm=psm_dig_level_m
FREEZE threads=190
STATE hooks=stock v1_build=-1 shim=zero
INSTALLED shim=08de2800..08de2c30 hooks=08de2b41,08de2b91,08de2ba1
RESUME count=190 result=0
MLV2_RESULT=0 changed=1
```

`mod_loader.log`: `core_init 00000006`, `core_view_bias fe576000`, `core_load 4b746a97`.

[C] Screens in md7x:

| step | screen |
| --- | --- |
| MENU, then LEFT from the first tab | the sixth tab is `Mods` (1/1): `Hello A7M3` OFF, `Hello Action`, `Hello Options` OFF › |
| OK on `Hello A7M3` | ON |
| OK again | OFF |
| DOWN, OK on `Hello Action` | the menu closes to the shooting screen (the action posts MENU) |
| MENU | the Mods tab again, `Hello Action` now shows `Active` |

[C] Run md8x repeated md7x and then opened the submenu. Its install printed the same
`FREEZE skip=1`, `FREEZE threads=190`, `RESUME count=190 result=0` and `MLV2_RESULT=0 changed=1`, and
the toggle, action and reopen screens matched md7x. Then:

| step | screen |
| --- | --- |
| DOWN, DOWN, OK on `Hello Options` | submenu `Hello Options`: `< Back`, `Mod Status` OFF, `Greeting` Hi, `Repeat` 2x |
| OK on `Mod Status` | ON |
| DOWN, OK on `Greeting` | Hello |
| MENU | the shooting screen |

`mod_loader.log` at the end of md8x (after the two `core_*` blocks, one per `cat`):
`mod_on 04090000`, `mod_off 04090000` (the toggle), `mod_on 04d3d000` (the action),
`mod_on 0409c000` (`Mod Status`), `mod_cfg 00000001` (`Greeting`). `dmesg` had no `Oops` line in
md7x or md8x. The `NO CARD` in the final md8x screen is expected: this plan starts without a card.

## 4. Limits

- Only QEMU and Unicorn. Not run on an ILCE-7RM4A.
- Only 1.13. On another build the guard refuses if the bytes at any of the three sites, or at
  slot 6, differ.
- The install path used here is the serial console of the emulator. No camera-side install path (SD
  auto-boot companion, USB) exists for this target yet.
- The `psm_dig_level_m` exclusion matches the thread by name. On another firmware that thread
  could run user code, but that build would need its own target and checks.
- The recipe gives the options the records found necessary on this one host. It does not cover
  `PERIPHERALS`, the IMU, or HDMI.
