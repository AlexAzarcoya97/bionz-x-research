# E0807 — ILCE-7M3 4.04 in QEMU `sony-a7m3`: Mod Loader v2 ported to 4.04 (guard, shim, core); the SD worker installs it on cold boot and SMOD v2 switch, action and submenu items from the virtual card work in a seventh "Mods" tab and stop when the card leaves

Date: 2026-11-30. Offline only: the 4.04 package files, Unicorn, and QEMU on a macOS host with the boot
inputs of [E0791](0791-qemu-peripherals-vmstate-five-devices.md), the virtual SD slot of
[E0805](0805-ilce-7m3-virtual-sd-slot1-mount-and-sd-staged-diagnostic.md) and the SD boot companion of
[E0806](0806-ilce-7m3-persistent-sd-boot-companion-in-qemu.md). No camera, USB device, physical card,
service mode (Senser/Jiritsu) or real internal storage was involved; every guest write went to a
disposable qcow2 overlay of the emulator's eMMC image or to the guest's RAM.

Labels: [C] confirmed by disassembly of the 4.04 files, an emulation receipt or a QEMU run receipt,
[H] structural match to the ILCE-6400 layout, [I] inference, [A] assumption.

## 0. Short answer

- [C] **Reused, not re-derived.** The port follows the ILCE-6100 and ILCE-7C ports
  ([E9103](9103-a6100-mod-loader-port.md), [E9203](9203-ilce-7c-qemu-and-mlv2-port.md)): hook sites by
  unique byte signal, PLT constants by symbol through `.rel.plt` (`tools/research/arm_plt.py`), libObj
  event entries by `.dynsym`, tab-rectangle slots after the 48-byte prefix, v1 anchor at the end of
  `.bss`, shim in the `libtestcmd.so` cave. The ILCE-6400 menu facts come from
  [E0517](0517-pas-menulisttab-widgets-tabs-and-enter-action.md),
  [E0518](0518-full-menu-touch-prototype-and-tab-page-bindings.md) and
  [E0523](0523-mod-loader-ok-routing-diagnostics.md).
- [C] **4.04 is an older build of the same menu code.** `set_root` (`0x5828CA`) and `refresh`
  (`0x582A20`) have the ILCE-6400 shape with other constants (root pointer at `menu + 0x181AC`
  instead of `+0x186AC`; refresh frame `0x5C/0x10` instead of `0x6C/0x18`). There is no
  `enterSelectedItem`: the `ViewSettingMenu` enter action `0x21F0E0` requires view state 1 or 2
  (`view + 0x130`), takes widget `0xA056F604` as `PAS_MenuListTab`, gets the leaf with three
  `vtable + 0x28` steps from `view + 0x184` (`0x216EA8`, the ILCE-6400 `0x207C4A`) and calls the
  exported `PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*)` (`0x582FD0`); a zero return sets
  view state 1. That function, with the ILCE-6400 `enter_selected(menu, leaf)` arguments, is the
  4.04 `open_item` hook.
- [C] **`PAS_MenuListTab` members moved; `CmnViewSettingNode` did not.** The core's menu offsets
  are now macros (`mlv2.h` `MLV2_MENU_*`): tab `0x1D4`, page `0x1D8`, row `0x1DC`, title label
  `0x542C`, six rows at `0x9298` with stride `0x10A8`, row name label `+0x7A8`, row value label
  `+0xB18`, tab-bar icon `0x960` (ILCE-6400: `0x1F0`, `0x1F4`, `0x1F8`, `0x5470`, `0x9350`, `0x1118`,
  `0x7C8`, `0xB60`, `0x97C`). `CautionConfig.so` 4.04 keeps the node layout the core relies on
  (children `+4`, count `+8`, props `+0xC`, parent `+0x10`, depth `+0x14`, selected `+0x18`, SR
  `+0x1C`, index `+0x20`, state `+0x24`, size `0x28`). The ILCE-6400, 6400A, 6100 and 7C objects
  compiled from the changed sources are byte-identical to the unchanged sources (clang, same flags).
- [C] **Built and checked without ARM binutils.** Host clang plus a local single-object linker
  (flat images for shim and core, static executable for the guard with a local freestanding libc
  subset); `package.py --target ilce_7m3` records 23 shim relocations. NEON must not reach the
  camera: its Cortex-A5 is VFPv3-D16 without NEON (the kernel requires `HWCAP_VFPv3D16`, E0656, and the
  run140 guest reports `vfp edsp vfpv3 vfpv3d16 tls`), and the first clang core build had NEON struct
  copies. The tested clang binaries are built with `-mfloat-abi=soft -mfpu=none` and contain no VFP or
  NEON instruction; the reference build (`build_wsl.sh --target ilce_7m3`, gcc) keeps the repository's
  `-mfloat-abi=softfp`, adds `-mfpu=vfpv3-d16` (VFP allowed, NEON impossible) and fails on any NEON
  instruction. Unicorn: the guard passes 15/15 checks
  against a model `im.elf` mapping the real 4.04 libraries at other bases; shim + core pass 35/35
  checks executing the real patched 4.04 hook sites.
- [C] **QEMU, cold boots on one overlay.** The worker reads the pinned `MLV2.TAR`, `guard check`
  reports `STATE hooks=stock v1_build=-1 shim=zero`, `guard install` freezes all 176 `im.elf`
  threads and installs (`MLV2_RESULT=0 changed=1`). MENU then shows a seventh tab, title "Mods",
  row "Hello A7M3 OFF"; OK switches it ON (`on()` runs), OK again OFF (`off()` runs); MENU returns to
  the shooting screen with live view. Second cold boot: same; card ejected over QMP: the worker sets
  `sd-disabled`, the next menu open switches the mod OFF and restores the six stock tabs;
  reinserted card: hash re-checked, `A7M3_SD_REACTIVATED`, seven tabs again. `MLV2.OFF`, a changed
  archive (SHA-256 mismatch), no card and `/setting/disable_sd_boot` all leave the stock menu.
- [C] **All three item kinds in the firmware's own menu (runs 140, 142, 144).** An action item runs its
  entry and the core posts the MENU key through the 4.04 libObj `EventManager::push`, so the menu closes
  by itself; reopened, the row shows "Active" and OK stops it. An SMNU submenu opens with `< Back`,
  `Mod Status` and two option rows; options cycle, `Mod Status` switches the mod (its `on()` sees the
  selected indices), a change while ON calls the mod's cfg entry, `< Back` returns to the list. Entering
  and leaving the submenu call the native `PAS_MenuListTab` refresh `0x58308C` (binding `0x582660`,
  then tab bar, page dots and rows; vtable word at `0x8CD644`), the 4.04 counterpart of the ILCE-6400
  `0x5AC110` the core already calls, so the highlight, the selection and all rows agree (run142, which
  used the ILCE-6100/7C redraw-only path, showed the highlight one row off until the next key).
- [C] **Two worker defects found and fixed in QEMU.** `/dev/mmca1` is a static node: it exists
  before the firmware mounts the card and `open` fails (`ENXIO`, reader status 3); the worker's 20
  one-second retries ran out before a card mounted about 50 s after start (run127, run128 probes).
  The wait is now 120 s. Separately, a console re-install that rewrote the preloaded hook in place
  crashed the next process that loaded it (run129, overlay discarded); the installer now writes
  `*.new`, checks the SHA-256 and renames; run143 re-installed over the preloaded hook that way without a
  fault.
- [C] **First write on other bodies (section 6).** Every body with a physical install writes `/setting`
  and `/etc/ld.so.preload` once through Sony service mode: ILCE-6400 by the Senser file bootstrap
  (E0090), ILCE-6400A 1.01 by authenticated Jiritsu `054C:0336` with a loader pinned to `libJiritsu.so`
  `c3621c7e…` (E0681, E0554). ILCE-6100 and ILCE-7C have QEMU installs only. The 4.04 `libusbcmd.so` is
  byte-identical to the 6400A 1.01 copy, but `libJiritsu.so` (154,284 B, `f4ba0aaf…`) and
  `usb_extcmd.ko` (`e9ab051a…`, E0789) are different builds, so no install path is qualified for this
  body.

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| `viewUnified2.so` 4.04 | `f561a1e5fa0d10d55727dd4a10ced97c9613b698a40b489ff9317634485e5129` |
| `libObj.so` 4.04 | `1117453a969c9dedeb9bf6b006514fd9c2644a79085590a797189df109d64d23` |
| `libtestcmd.so` 4.04 (10,128 B, RX filesz `0x203C`) | `2f90a95259cc5320efe064fb2bd4e0bdd6ddfd185a023d57f7a37373c9db47d2` |
| `im.elf` 4.04 | `de26c4b208d9d4524a0d0e76474b626ddd5902a868c2b271d19ec1c7caffdbe5` |
| QEMU | 11.1.3 + overlay at `fd2ca631` (binary `df635ee5…`, unchanged since E0805) |
| Final set (rel3, runs 143–144; runs 126–142 used `core.bin` `fc0f07ff…` without the native submenu refresh and `HelloA7M3.mod` 228 B `61c9f3f7…`, otherwise identical) | `core.bin` 14,320 B `3b4246d368088449658a481a4ce90217730427969cd0d5aad1a34d9b0f0bc899`; `HelloA7M3.mod` 568 B `7e923ee7…`, `HelloAction.mod` 568 B `71f44252…`, `HelloOptions.mod` 856 B `d1bfbb0d…` (one `hello_mod.c` ELF); `MLV2.TAR` 40,960 B `e91b01b0e088cb6d2b1bf84f6072da0548e81e659abfcb0638fec525eb3a7716`; worker with digest 5,151 B `69008ad9…`; installer card `ad21a6ca…` |
| `shim.bin` (`-DMLV2_TARGET_ILCE7M3`) | 1,300 B, `b090d3ccb6b1e17f5dd3223da5b7fb6b343ffc6da4fec0f4dcdf6bf1b12d8ef0` |
| `core.bin` | 14,300 B, `fc0f07ffceb88cb983ca3ab9ea2ad3d4227bb9f0ec9ee69b0037c9469acc16b3` |
| `mlv2.req` (ML2Q v2, 23 relocations) | 1,444 B, `47f714ff76108d77c7db3c758aa59f94de2d93bb76a9560017940ea4b93f089b` |
| `mlv2_guard_arm` (static, local libc subset) | 15,837 B, `04acd89254767bfbe761e8ca79cf8fdf5c47c075c50587a429954845f89c1187` |
| `HelloA7M3.mod` (`hello_mod.c`, SMOD v2, no hooks) | 228 B, `61c9f3f7034ab6be9336859390e72982b53d16fe0465d6559fc8358f96f0d132` |
| `MLV2.TAR` (guard, mlv2.req, core.bin, HelloA7M3.mod) | 40,960 B, `f17c4e7f808524cd27fc080fe1aaf18cd27e6dce87a5077db7d0c7ef75d82b33` |
| Worker `sd_boot_ilce7m3.sh` + `set -- <digest>` (120 s card wait) | 5,151 B, `42344ecf71a68af38ea666952955e4f08a74802a35b6d83fcde7d427d9f10c36` |
| Hook / reader (unchanged from E0806) | `83e395c5…` / `6e2539e5…` |
| Cards (4 GiB SDHC FAT32) | installer `83919dbe…`, `MLV2.OFF` `9a2d3725…`, no package `824764c7…`, changed archive `d83cc0ef…` (archive `50733ecf…`, one byte of `core.bin` flipped) |

The binaries, the local linker and the libc subset are not committed; `build_wsl.sh --target ilce_7m3`
(arm-linux-gnueabi-gcc) is the reference build and produces different bytes. A camera install would
have to use binaries whose hashes were themselves run through this procedure.

## 2. Layout (all in `tools/native_camera/mlv2/ilce7m3_layout.py`, checked by `tests/test_mlv2_ilce7m3_layout.py`)

| Item | 4.04 | ILCE-6400 | Evidence |
| --- | --- | --- | --- |
| `set_root` site (after `push {r3,r4,r7,lr}`) | `0x5828CA`, 16 B, 2 mod 4 | `0x5AB654` | [C] unique 20-byte signal; resumes `+0x10`, cbz path `+0x1C` |
| `refresh` | `0x582A20`, 16 B (14 replayed) | `0x5ABA80` | [C] |
| `open_item` = `openLevel2Popup` | `0x582FD0`, 12 B (8 replayed) | `0x5AC044` | [C] 12-byte prologue occurs 4 times (other menu classes); 16-byte signal unique |
| `GEN_Label::setTextDirect` PLT | `0x158B48` | `0x14F6D0` | [C] `.rel.plt` |
| `Widget::setMode` PLT | `0x15EFF8` | `0x155A68` | [C] |
| Tab rectangle slot 6 | `0x790DE4`, `0x790E64` | `0x802A04/64`, `0x802A84/E4` | [C] prefix only at `0x790DB4`, `0x790E34` |
| v1 anchor | `0xA8DF9C` (end of `.bss`) | `0xB78C40` | [C] |
| Shim cave | `libtestcmd.so + 0x2800`, 2,048 B | same | [C] past EOF `0x2790`, inside the last RX page |
| `g_pEvtMgr`, `Event::Event`, `EventManager::push`, `_Znwj` | libObj `0x13288B8`, `0x8629DD`, `0x863F89`, ARM PLT `0x100A54` | — | [C] `.dynsym`, `.rel.plt`; MENU event id `0x15010102` present |
| Menu members | see section 0 | E0517/E0518 | [C] getters `0x5816B0..0x5816CE`, row draw `0x582918`, widget list `0x580B4C`, `PAS_BtnPopup` ctor `0x5B4AF0` and value setter `0x5B48C6`; tab-bar icon `0x960` [H] (same registration slot as `0x97C`) |

Guard changes for this target: 4.04 original bytes; the `set_root` patch is
`00bf dff800f0 <entry> 00bf00bf00bf` (a 2-byte `nop` keeps the `ldr.w pc` literal word-aligned; an
unaligned load to PC is UNPREDICTABLE on ARMv7); the `open_item` patch keeps the original bytes after
the replayed eight. Trampoline: 4.04 replays. Core: `MLV2_TARGET_ILCE7M3` shares the a6100/a7C branches for the libObj
event path (no ModsTabLook hook, direct `g_pEvtMgr`), but not their redraw-only submenu switch: it
defines `MLV2_MENU_REFRESH_OFF` and calls the native `PAS_MenuListTab` refresh `0x58308C` when a
submenu opens or closes, as the ILCE-6400 build calls `0x5AC110`.

## 3. Unicorn

- `tools/native_camera/mlv2/test_mlv2_ilce7m3_guard_unicorn.py BUILD LIB` (15 checks): `check` on a
  stock process (biases from `/proc/<pid>/maps`), `install` (three sites, both rectangle slots,
  relocated shim, all threads detached), `check` after install (`v2`/`shim`), second install is a
  no-op, a library with one changed byte at `open_item` is refused with nothing written, a request
  with a changed shim byte is refused.
- `tools/native_camera/mlv2/test_mlv2_ilce7m3_unicorn.py BUILD LIB` (35 checks): the real 4.04 code
  around the hooks is executed. At each resume point the registers and stack equal the original
  prologue's, and the function leaves through its own epilogue with callee-saved registers restored.
  The Mods tab is built (7 children), the title and row texts land on the 4.04 labels, OK on the mod
  runs `on()`/`off()` and returns 0 without entering the original function, a native leaf reaches the
  original `openLevel2Popup`, `sd-disabled` switches the mod OFF and restores the stock root, a core
  with a changed byte is refused (`core_bad`) and a mod with a changed byte is listed `ERR` and never
  runs. With `HelloAction.mod` and `HelloOptions.mod` present: the action item posts the MENU key as
  `operator new(16)`, `Event(0x15010102, 4, 1)`, `EventManager::push(g_pEvtMgr, ev, 1)` at the 4.04 libObj
  entries, shows "Active" and stops on a second press; the submenu enters through the native refresh
  with page 1 / row 1 (`Mod Status`), options cycle, cfg runs only while ON, and Back returns to the list.

## 4. QEMU runs (cold boots; card attached over QMP 40 s after start; first-boot wizard replayed by HMP keys, E0794)

| Run | Overlay | Card | What | Result |
| --- | --- | --- | --- | --- |
| run126 | new `run126-ovl` | installer | console install | 3 × `OK`, preload line |
| run127 | run126 | installer | cold boot + menu | worker `rc=3` after 20 s: card not yet mounted; stock menu (control screenshots) |
| run128 | run126 | same card | `/dev/mmca1` probe every 15 s | 45 s: `No such device or address`; 60 s on: readable; worker again `rc=3` |
| run129 | run126 | installer | console re-install over the preloaded hook | `busybox` crashed in `ld.so` loading the half-written hook; overlay discarded |
| run130 | new `run130-ovl` | installer | console install (`*.new`, check, rename) | 3 × `.new: OK`, preload line |
| run131 | run130 | installer | cold boot + menu | `card.tar: OK`, `guard check` stock, `FREEZE threads=176`, `INSTALLED`, `RESUME count=176`; seventh tab "Mods", "Hello A7M3 OFF" → ON → OFF; `core_load fadd5c04`, `mod_on/mod_off 040c2000`, `HELLO_A7M3 on/off`; live view after exit |
| run132 | run130 | installer | second cold boot; ON, eject, menu, reinsert, menu | installed again; after eject `PACKAGE_UNAVAILABLE`, menu shows 6 tabs, `mod_off` + `HELLO_A7M3 off`; after reinsertion `card.tar: OK`, `REACTIVATED`, 7 tabs |
| run133 | run130 | `MLV2.OFF` | cold boot + menu | `PACKAGE_UNAVAILABLE rc=1`, nothing extracted, stock menu |
| run134 | run130 | changed archive | cold boot + menu | `card.tar: FAILED`, nothing extracted, stock menu |
| run135 | run130 | none | cold boot + menu; create `/setting/disable_sd_boot` | "NO CARD", `rc=3` after the wait, stock menu |
| run136 | run130 | installer + flag | cold boot | no `/tmp_bt` tmpfs, no worker, no receipt (300 s check); then the host key/console helpers were killed (see note) |
| run137 | run130 | installer + flag | cold boot + menu; uninstall | no `/tmp_bt` tmpfs, no worker, no receipt, stock menu; uninstall (preload line first, then files) leaves no `/etc/ld.so.preload*` and the stock `/setting` listing (plus the firmware's own `Backup.bak`/`Backup.bin` rewrite) |
| run138 | run130 | installer | cold boot after uninstall | no preload, no tmpfs, no worker, stock menu, live view |
| run139 | run130 | three-mod installer | console install | 3 × `.new: OK` |
| run140 | run130 | three-mod installer | action item | `HELLO_ACTION run`, `action_close`, menu closed by itself; reopened "Active"; OK → `stop`; OK again → run + close; guest `/proc/cpuinfo` `vfp edsp vfpv3 vfpv3d16 tls` (no NEON) |
| run141 | run130 | three-mod installer | submenu | host helpers killed again after the wizard (see note); no menu data |
| run142 | run130 | three-mod installer | submenu (redraw-only core), helpers in their own session | `HELLO_OPTS on 0,1`, `cfg 1,1`, `cfg 1,2`, `off 1,2`, Back to the list; highlight one row off on entry |
| run143 | run130 | rel3 installer | console re-install over the preloaded hook (`*.new` + rename) | 3 × `.new: OK`, no fault |
| run144 | run130 | rel3 installer | all three kinds in one boot | switch ON/OFF; action run/close/"Active"/stop; submenu entry highlights `Mod Status` with all rows, ON, Greeting, Repeat (cfg), OFF, Back focuses the submenu row; live view after exit |

Repository checks on the branch after merging `origin/main` `75bd1751`: `python -m unittest discover -s
tests -q` ran 4002 tests, 414 skipped, with 18 failures and 1 error, all in tests that need locally built
QEMU binaries (a6000 machine, SDIO, DWC3 composite, TCG trace) and identical to the local baseline before
these changes; `python -m tools.research.ci_check --summary` passed 6/6. (The README and status panel keep
the project's recorded snapshot, 3547 tests from E9229; this record does not replace it.)

Note on runs 136 and 141: the console feed, key script, quit timer and log pipe of the host launcher died
together about two minutes after the wizard while QEMU kept running until its own timeout; the guest
showed no fault. From run142 on the helpers run in their own session (`setsid`), and it did not recur.

No exception-monitor dump or kernel oops in runs 130–138. With the companion installed, runs 131–137 are seven consecutive cold boots of one overlay; the UI and live view work in each. Screenshots and console logs stay outside
the repository, in the owner's local run directory; they are not published.

## 5. Assumptions and limits

- [A] Emulated boot inputs and options of E0805/E0806 (powered sub-micro frames, `idt-reg-readback`,
  thermistor, DFE low-power, still-capture, movie-codec HLE, `hdmi-lwaitstat`); the first-boot wizard
  is replayed every boot because settings do not persist (E0797).
- [I] The tab-bar icon at `menu + 0x960` set to mode 3 by the shim matches the ILCE-6400 v1 behaviour
  at `+0x97C`; the screenshots show no visual difference besides the seventh tab.
- The Mods tab shows the sixth tab's icon (no ModsTabLook on 4.04).
- The test mods have no hooks; a mod that patches firmware code needs 4.04 addresses of its own.
- The negative and uninstall runs (133–138) used the rel1 core; rel3 only adds the native refresh call on
  submenu entry and exit.
- The binaries are from host clang plus local tools; `build_wsl.sh --target ilce_7m3` (gcc, now part of
  the CI Native Probes job with a NEON check) produces different bytes that have not been run in QEMU.
- Install was done from the guest root console. No qualified write path to `/setting` and `/etc`
  exists for a physical a7 III (E0806 section 5), and `warm.mode=2` resume semantics are not verified.

## 6. First write on the bodies that have one, and what the ILCE-7M3 lacks

| Body | One-time `/setting` + `/etc/ld.so.preload` write | Source |
| --- | --- | --- |
| ILCE-6400 | Senser service-mode file bootstrap of the native USB debugger launcher (`tools/deploy_native_usb_debugger.py`); later writes through that debugger | E0090, E0401 |
| ILCE-6400A 1.01 | `tools/research/a6400a_sd_boot_install.py install`: authenticated Jiritsu `054C:0336` session, live `libJiritsu.so` checked against `c3621c7e…`, files staged under `/tmp/jiritsu`, a worker copies them to `/setting`, backs up an existing preload to `ld.so.preload.stock_bak`, appends one line, host readback; `uninstall` reverses it | E0681, E0554, E0525, E0668 |
| ILCE-6100, ILCE-7C | none on a camera; QEMU overlays only | E9102, E9103, E9203 |
| ILCE-7M3 4.04 | none qualified | this record |

Missing for the ILCE-7M3 4.04, piece by piece: (1) Senser/service-mode entry and authentication on this
body (service-mode USB identity, authentication rounds); (2) the 4.04 `libJiritsu.so` (`f4ba0aaf…`,
154,284 B, a different build from the 6400A `c3621c7e…`) file staging and worker commands, and a 4.04
qualification of the RAM loader `jiritsu_ram_loader.S`, which is built for the 6400A library; (3) for the
debugger route, the 4.04 `usb_extcmd.ko` (`e9ab051a…`) matches no qualified body (E0789), while
`libusbcmd.so` is byte-identical to the 6400A 1.01 copy (`23b94deb…`). The owner's rules exclude
Senser/Jiritsu and the USB debugger on this camera until such a path is qualified.

## 7. Next boundary

1. A qualified, reversible install path on the physical body (owner decision) and a read-only check
   of the camera's library hashes against this record.
2. A mod with 4.04 hooks (for example a 4.04 port of an existing ILCE-6400 mod) through the same chain.
3. ModsTabLook tab artwork for 4.04 (alcor index lookup in libObj 4.04).
