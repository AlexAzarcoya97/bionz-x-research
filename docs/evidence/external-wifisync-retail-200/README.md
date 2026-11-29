# External receipt: WiFiSync build-specific values on ILCE-6400 retail FW 2.00 (`8.2.5.7`)

Date: 2026-11-29. Contributor: the author of the pull request that adds this file, working with an
AI assistant (Claude). Scope: the values that `mods/wifisync/` pins to one firmware build (found
with the method below), re-read from Sony's public updater (`8.2.5.7`), and the `ilce_6400_8257`
build target that uses them. This record is **not an upstream a6400 milestone**. It does not change
the a6400 status snapshot or its test count.

The analysis used no camera, USB device, debugger or emulator; the one camera reading below comes
from a separate read-only USB debugger session of the contributor. Extracted binaries were parsed
and disassembled as data; no extracted binary was executed. The `8.2.5.7` package was built offline
and has not run on a camera.

## Inputs

| Input | Size (B) | SHA-256 |
| --- | ---: | --- |
| `Update_ILCE6400V200.exe` (Sony public updater) | `314,230,712` | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `nflasha15_unpacked/lib/libmpr.so` | `12,740,352` | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libInfraFsys.so` | `411,548` | `75f24fd03f4a187563622d6320f0690108fa6e231ac6e84cbda9303b8dc9af2c` |
| `nflasha3_unpacked/av-cam.bin` (identity only) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha7_unpacked/bin/busybox` | `228,444` | `c8aff800b28c9e61d3a857e146926b3ee9cec1ae93133805479d17f60199970a` |

Tools: repository `main` at `12450822` for the analysis and `edd7be1f` for the build (no change to
`mods/wifisync/`, `tools/native_camera/mlv2/` or `tools/research/pack_mod_v2.py` between them);
`ma1co/fwtool.py` at `cdba742b73eed5981480c326aeb30033aabf0223`; Capstone 5.0.7; pyelftools;
`llvm-objdump` (Xcode); Ubuntu 24.04 container with `arm-linux-gnueabi-gcc` 13.3.0 and GNU `ld`
2.42 for the builds.

`libmpr.so` and `av-cam.bin` have the hashes used by [E0756](../0756-opengate-a1-libmpr-hook-sites-and-guarded-test-kit.md)
and the [retail Open Gate receipt](../external-open-gate-retail-200/README.md), so this is the same
updater image as the repository's `firmware/extracted_a6400` tree.

**Not available:** the captured `8.2.6.0` libraries (`artifacts/dumps/a6400-live-lib/`, E0524
`nflasha15.bin`). Every `8.2.6.0` value below is the value pinned in `mods/wifisync/` at
`12450822`, not a value re-read from the captured files.

## Method

1. Read every file under `mods/wifisync/` (14 files), `tools/research/wifisync_contracts.py`,
   `wifisync_embed.py`, `wifisync_client.py`, `tests/test_wifisync_contracts.py`,
   `tests/test_wifisync_scripts.py` and `docs/WIFISYNC_MOD.md`.
2. `git grep` over the same files for hexadecimal literals of 5 or more digits, `\x..` byte strings,
   decimal literals of 5 or more digits and absolute paths (`/usr`, `/dev`, `/proc`, `/sys`, `/bin`,
   `/sbin`, `/tmp_bt`, `A:/`). Each hit was classified as build-specific, hardware/unit-specific,
   protocol/test constant or generic Linux.
3. Listed every external command `wifisync_ap.sh` runs and resolved it in the unpacked root
   (`nflasha7`) and `/usr` (`nflasha15`) partitions.
4. For each build-specific value: dynsym lookup, bytes at the pinned offset and at the symbol,
   uniqueness of the identity bytes, Thumb disassembly, callers (Thumb `BL`/`BLX`, 32-bit words
   equal to the address with and without the Thumb bit, words carrying `R_ARM_RELATIVE`, and
   `LDR rX,[pc,#imm]` followed by `ADD rX, pc`), and dynamic relocations over the hooked function.

## Observations

### 1. Build identity of the package

- Kernel banner in `nflasha3_unpacked/vmlinux.bin`: `Linux version 3.0.27_nl-rt106+
  (jp10239@dic-build-scm-150) (gcc version 4.5.1 (20170415 (Sony CE Linux 8.2.5.7)) ) #1 SMP
  PREEMPT RT Mon May 27 14:09:40 JST 2019`. `nflasha7_unpacked/version.txt`: `38111_03.2019052701`.
- The live `8.2.6.0` banner recorded in [E0410](../0410-wifi-mmcio-mount-root-cause.md) is
  `(jp10239@dic-build-scm-348) … (Sony CE Linux 8.2.6.0) … Tue Aug 10 13:03:39 JST 2021`.
- The `.comment` sections of both libraries name `Sony CE Linux 8.2.5.7`.
- The contributor's ILCE-6400 reports this same string in `/proc/version`, read through the USB
  debugger: `Linux version 3.0.27_nl-rt106+ (jp10239@dic-build-scm-150) (gcc version 4.5.1
  (20170415 (Sony CE Linux 8.2.5.7)) ) #1 SMP PREEMPT RT Mon May 27 14:09:40 JST 2019`.

### 2. Inventory of build-specific values

| # | Value (file) | `8.2.6.0` pinned | `8.2.5.7` observed | How found |
| --- | --- | --- | --- | --- |
| 1 | `LIBMPR_LEN` (`wifisync_mod.c`) | `12,665,872` | `12,740,352` | file size |
| 2 | `LIBMPR_FNV4096` | `0x409F7B77` | `0x7A4ED0D1` | FNV-1a of bytes `0..4095` |
| 3 | `LIBFSYS_LEN` | `411,504` | `411,548` | file size |
| 4 | `LIBFSYS_FNV4096` | `0xE1C5B626` | `0x61E41F02` | FNV-1a of bytes `0..4095` |
| 5 | `MPR_CON_PUT_WS_OFF` (`wifisync_mod.c`) | `0x00869D24` | `0x008791A4` (delta `+0xF480`) | dynsym `_ZNK10MprMonCtrl16ConPutWriteStillEPN5MprIf13Cb_WriteStillE` = `0x008791a5`, size 304 |
| 6 | `--hook` target, reference VA (`build_wsl.sh`) | `0x079add24` | `0x079bd1a4` | `0x07144000` + #5 |
| 7 | `ws_resume` (`wifisync_hook.S`) | `0x079add31` | `0x079bd1b1` | `0x07144000` + #5 + `0x0C`, Thumb bit |
| 8 | `ws_lit_r1` (`wifisync_hook.S`) | `0x00b1b624` (file word at `+0x00869E30`) | `0x00b2d17c` (file word at `+0x008792B0`) | literal of `LDR r1,[pc,#0x100]` at hook `+0x0A`, copied the same way as the `8.2.6.0` value |
| 9 | `camera_id` in `/status` (derived from #4) | `0xA6C5B626` | `0xA6E41F02` | `0xA6400000 \| (FNV & 0xFFFFFF)`, no code change needed |

Cross-check: E0698 section 2 and `tools/research/wifisync_contracts.py` (`EXPECT`, hook check) already
record `0x7a4ed0d1`, `0x61e41f02` and `+0x008791a4` for this package.

Values equal to the `8.2.6.0` pins:

| Value | Pinned and observed | How found |
| --- | --- | --- |
| 12 hook bytes (`build_wsl.sh`, `--hook`) | `2de9f0410d4600af04464049` | bytes at #5; the 12-byte string occurs once in the `8.2.5.7` file |
| 8-byte hook check in `fsys_resolve()` | `2de9f0410d4600af` | same bytes (the 8-byte string alone occurs 55 times in the file) |
| `Fsys_Open` offset / identity | `0x0001BF84` / `2de9f04f8946` | dynsym `0x0001bf85`, size 2192 |
| `Fsys_Read` | `0x00018588` / `2de9f04f0e46` | dynsym `0x00018589`, size 552 |
| `Fsys_Close` | `0x00018388` / `7a492de9f0410546` | dynsym `0x00018389`, size 512 |
| `Fsys_Stat` | `0x0001A544` / `2de9f0410e46` | dynsym `0x0001a545`, size 448 |
| `Fsys_FindFirst` | `0x00019478` / `2de9f0438846` | dynsym `0x00019479`, size 444 |
| `Fsys_FindNext` | `0x00019634` / `53492de9f843` | dynsym `0x00019635`, size 356 |
| Loader jump template check | `dff804f000bf00bf` | Mod Loader v2 constant, not a firmware value |
| Reference bases / layout | `libmpr` `0x07144000`, `libInfraFsys` `0x04cde000`, `reference_layout_ilce6400.txt` | used unchanged by the `ilce_6400_8257` targets of `open_gate` and `menu_touch_full` |

Classified as not build-specific: syscall numbers and clone flags (ARM EABI, same kernel
`3.0.27_nl-rt106+`), `/proc/self/maps`, `/proc/modules`, `/proc/version` (read for display only),
`/proc/sys/net/*`, `/tmp_bt/...`, `A:/mods/...`, `A:/DCIM/...`, TCP port `8765`, the AP addresses
`192.168.122.0/24`, and the WL_REG_ON pin (port 9, bit 18), which
`tools/native_camera/wifi_5ghz_bootstrap.sh` derives from Backup IDs `0x00F905ED`/`0x00F905EE`
(unit configuration, not code).

### 3. `libInfraFsys.so`: six entry points

- Each of the six offsets used by `fsys_resolve()` is the start of the dynsym function of that
  name, and the pinned identity bytes match there (table above).
- `Fsys_Close` and `Fsys_FindNext` begin with `LDR r1,[pc,#0x1e8]` and `LDR r1,[pc,#0x14c]`, one
  instruction before their `push.w`; the dynsym address is that `LDR`, and the pinned identities
  include it. The bytes before these two entries are the previous function's literal pool.
- `Fsys_FindFirst` clears `0x828` (2,088) bytes of its third argument before `PrFILE_fsfirst`;
  the mod's `find_buf` is 2,112 bytes. `Fsys_Stat` clears 32 bytes of its second argument before
  `PrFILE_fstat`; the mod passes a 32-byte buffer.
- The library has no `DT_TEXTREL` and no dynamic relocation inside `.text`.
- 6-byte identities are not unique in the file: `Fsys_Open` 3 occurrences, `Fsys_Read` 3,
  `Fsys_Stat` 8; `Fsys_Close`, `Fsys_FindFirst`, `Fsys_FindNext` 1 each.
- Body SHA-256 in `8.2.5.7` (symbol address to symbol size), for comparison with the captured file:

  | Function | SHA-256 of the body |
  | --- | --- |
  | `Fsys_Open` | `9dfb868d981e56375f52e4729ed686540e762bd3c72757f33dc7385e540a4d95` |
  | `Fsys_Read` | `e1d6f95d21ea4ef6cdc44704ffd18e2c8b3ec63794b8c80150c8eedee048527a` |
  | `Fsys_Close` | `dd856bf5c9e2867f4c53ef7f42af3faff566b6ed6fc8faa0340182fcbb64fdbd` |
  | `Fsys_Stat` | `d324877b28ce47da278025506e67c1197b5c11376ecaadc963d0a15cd92a5683` |
  | `Fsys_FindFirst` | `cba6c4159be86c71b1e31b4009fed754e7875728d2de7eb680403da2c0694b34` |
  | `Fsys_FindNext` | `2fc99d1e0082121d46a2d651fe6b6b3d0fe4f0a5feb95bad46a6e2c447d4a1c6` |

### 4. `libmpr.so`: `MprMonCtrl::ConPutWriteStill`

- Entry `0x008791A4`; the four bytes before it are a literal word with an `R_ARM_RELATIVE`
  relocation (`0x008791A0`), so the entry is not preceded by hidden instructions.
- Instructions `+0x00`..`+0x0B` decode as in the `wifisync_hook.S` header: `push.w {r4-r8,lr}`,
  `mov r5,r1`, `add r7,sp,#0`, `mov r4,r0`, `LDR r1,[pc,#0x100]`; `+0x0C` is `mov r8,r5`, the
  resume point. In the disassembly of the whole 304-byte symbol, no branch targets `+0x00`..`+0x0B`.
- The literal at `+0x10C` (`0x008792B0`) holds `0x00b2d17c`, the address of
  `"CbWriteStill ... errCd : "` (one occurrence in the file). Named callees:
  `MprMonCtrl::CnvErrCd` and `MprMonCtrl::ConPutEntryId`.
- References: one Thumb `BL` at `0x0053A5CA` and one 32-bit word at `0x0000F9AC` (its `.dynsym`
  entry). No `BLX`, no `R_ARM_RELATIVE` word and no `LDR rX,[pc,#imm]` + `ADD rX, pc` pair resolves
  to the function. No other file in `nflasha15_unpacked/lib` or `bin` contains the mangled name.
- The caller prints `"--- ProcCbWriteStill ---"` and `"WriteStill Result ..."` (literals at
  `0x0053A6D0`, `0x0053A6D4`) on its success path just before the call; its error path prints
  `"WriteStill retAccessPathMaxSize is too small"` and skips the call.
- SHA-256 of the instruction bytes `+0x00`..`+0x10B`:
  `ebe1c7100711811e5be4eb1b7b8446090fbdfac1ef63ee9b5cf1ec8b4fb564b6`; of the whole 304-byte symbol:
  `d83647119247d8d56f95d420e469300bca45080a30b868e70ef4c233c1b6f3f3`. The whole-symbol hash
  includes the literal pool, whose words differ between builds when `.rodata` moves, so it is
  expected to differ even when the instructions match.
- Shifts: `.text` `+0xF480` here, the same delta E0756/E0757 measured for the `tkhd`/`stsd`
  functions and the retail Open Gate receipt for `.text`. The string delta is `+0x11B58`
  (`0x00b2d17c - 0x00b1b624`), not the `+0x11B38` that receipt gives for `GetPictureSize` tables.

### 5. Loader behaviour with the default package (source reading, not executed)

- At `0x00869D24` the `8.2.5.7` file holds `536a38609b1b9e4294bf384b`, not the declared original
  bytes. `tools/native_camera/mlv2/core.c` `toggle()` compares every hook target with its original
  bytes before loading the code and marks the mod invalid (`tgl_err 2`, shown as `ERR`) on a
  mismatch, so `ws_on()` would not run. `fsys_resolve()`'s library size check does not run in that
  case; when it runs, it is a second barrier for the worker only and does not remove a hook.
- The reverse case (the `ilce_6400_8257` package on an `8.2.6.0` body) is not established: the bytes
  at `+0x008791A4` of the `8.2.6.0` `libmpr.so` were not read.
- RLC1 (`maps_bases()`, `reloc_apply()`) uses the runtime base of the mapping named `libmpr.so` at
  file offset 0 and the reference range of `reference_layout_ilce6400.txt`
  (`0x07144000`..`0x07e2c000`). `0x079bd1a4` and `0x079bd1b1` lie inside that range.

### 6. AP script environment in the `8.2.5.7` package

- Present: `/usr/kmod/{wlanIrq,compat,cfg80211,mmc_core,mmcioWrapper,bcmdhd}.ko` (module names
  equal to the file names; `bcmdhd` depends on `mmc_core,cfg80211`; `vermagic
  3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7`), `/usr/wlan/bcm/bcm4339.bin` (558,561 B,
  `6b720704…`), `/usr/share/network/nvram/high/bcm4339_H_14.txt` (`aa5g=1`, `ccode=XR`,
  `regrev=88`), `/usr/bin/wl`, `/usr/bin/wpa_supplicant` (v2.1-devel, `nl80211`, `-B`, `-f`, `-P`,
  AP support string present), `/usr/bin/wpa_cli`, `/usr/sbin/dhcpd` (`-cf`, `-lf`, `-pf`).
- `bcmdhd.ko` declares `firmware_path`, `nvram_path` and `op_mode` parameters.
- `libWlanResource.so` (35,248 B), `GPIO2SDIO.elf` and `SDIO2GPIO.elf` contain the word
  `0xC0104702` and the string `/dev/gpio`. The kernel driver behind `/dev/gpio` was not located.
- BusyBox `v1.13.4 (2017-04-15)`: the recovered 90-name applet table lists `sh`, `insmod`, `rmmod`,
  `ifconfig`, `usleep`, `sleep`, `grep`, `kill`, `cat`, `rm`, `chmod`, `echo`; it does not list
  `tee` or `printf`, and the `ash` builtin name table does not list `printf`. fwtool did not
  extract symlinks, so the applet links on the root file system were not checked.
- `bcmdhd.ko`, `cfg80211.ko`, `wpa_supplicant`, `libWlanResource.so` and `bcm4339.bin` have the
  sizes and SHA-256 prefixes listed in [E0407](../0407-bcm4339-insmod-args-and-zve10-diff.md) (whose
  header calls its input `8.2.6.0`; E0410 later records that the extracted tree is not the live
  build). E0410 records different sizes on the live `8.2.6.0` body (`bcm4339.bin` 564,167 B,
  `libWlanResource.so` 35,204 B, `mmc_drv.ko` 224,064 B; package: 558,561 B, 35,248 B, 224,248 B).

## Build target `ilce_6400_8257`

Values 1 to 8 are selected with `-DTARGET_ILCE6400_8257=1` (`wifisync_mod.c`, `wifisync_hook.S`) and
the hook target in `build_wsl.sh --target ilce_6400_8257`, the pattern of `mods/open_gate/` and
`mods/menu_touch_full/`. The default target (`ilce_6400`) keeps the `8.2.6.0` values. As in
`mods/open_gate/build_wsl.sh`, a `MOD_TARGET` environment variable sets the target when no option is
given, so it must be unset for the default build.

`test_wifisync_unicorn.py --target ilce_6400_8257` (or `--target=ilce_6400_8257`) checks the packed
hook against the public-updater `libmpr.so`: target, 12 original bytes, the RLC1 resume word equal to
the hook address + `0x0D`, and `ws_lit_r1` equal to the library word at hook + `0x10C`. That library
is required for this target. For the default target the two library checks are skipped when the
captured library is absent, and a skip fails the run unless `--allow-skip` is given. The two targets
write separate receipts (`receipt.json`, `receipt-ilce_6400_8257.json`).

Builds in one Ubuntu 24.04 container (`arm-linux-gnueabi-gcc` 13.3.0, GNU `ld` 2.42), `MOD_TARGET`
unset unless shown:

| Sources | Target | `WiFiSync.mod` bytes | SHA-256 |
| --- | --- | ---: | --- |
| `edd7be1f` (before this change) | default | 35,744 | `be3b7091f601c94ec0c3e84128fa5cd6f31e5554a4e6bb5102a013ce51f77069` |
| this change | no option, and `--target ilce_6400` | 35,744 | `be3b7091f601c94ec0c3e84128fa5cd6f31e5554a4e6bb5102a013ce51f77069` |
| this change | `--target=ilce_6400_8257`, and `MOD_TARGET=ilce_6400_8257` with no option | 35,744 | `85aed239ebd806d9baf6e8a367493d6fcf28cca5da0beeb33a9e1d76116ce0b9` |

The SHA-256 depends on the toolchain and the source state; the 29,672-byte package recorded in the
README and E0698 came from another toolchain and an earlier source state.

- `ilce_6400_8257` package: one hook, target `0x079bd1a4`, original bytes
  `2de9f0410d4600af04464049`; `pack.json` lists one RLC1 word, `0x79bd1b1` (`libmpr.so`); the
  disassembly shows `ws_lit_r1` `0x00b2d17c` and `ws_resume` `0x079bd1b1`. The two packages differ
  in 41 bytes; the disassembly differs in the immediates of values 1 to 5 and 9 and in the two
  trampoline words.
- `ilce_6400_8257` with the public-updater `libmpr.so`: `PASS reloc_resume_is_hook_plus_0x0d`,
  `PASS hook_orig_bytes_match_firmware`, `PASS ws_lit_r1_matches_firmware_literal`,
  `checks=95 failures=0 skipped=0`, exit 0.
- `ilce_6400_8257` without that library: `FAIL firmware_library_present`, exit 1.
- Default target without the captured library: `checks=93 failures=0 skipped=2`, exit 1, and with
  `--allow-skip` exit 0.
- Mutations, `ilce_6400_8257` test: a package with `ws_lit_r1` `0x00b2d17d` stops at
  `FAIL ws_lit_r1_matches_firmware_literal  0x00b2d17d != 0x00b2d17c`; one with `ws_resume`
  `0x079bd1b5` at `FAIL reloc_resume_is_hook_plus_0x0d  0x79bd1b5`; the default package at
  `FAIL hook_target  0x079add24`.
- Coverage: 76 checks (72 core assertions and 4 runner checks) run the portable core, built without
  the target define, under Unicorn. The other 19 parse the `.mod`; of those, `hook_target`, the RLC1
  resume word, the original bytes and `ws_lit_r1` depend on the target. The trampoline, `fsys_resolve()` and the
  rest of `wifisync_mod.c` are not executed.
- `python -m tools.research.wifisync_contracts`: `checks=22 failed=0`; `mod_pins_libmpr_len` and
  `mod_pins_fsys_len` now require both builds' sizes in `wifisync_mod.c`.
- `python -m unittest tests.test_wifisync_contracts tests.test_wifisync_scripts`: `Ran 14 tests`,
  `OK`.

## Inferences

- The port to `8.2.5.7` changes values 1 to 8 of the inventory; the Fsys side keeps its offsets and
  identity bytes; its size and FNV pins change.
- Same function in both builds, for `ConPutWriteStill`: same mangled name, same 12 bytes, same
  resume instruction, a `.text` delta equal to the delta of three other `libmpr` functions, and a
  first literal that is the function's own banner string. For the Fsys entries: same offsets and
  identity bytes. Neither is a byte comparison with the captured file, which was not available.
- The four `printf … | tee …` lines of `wifisync_ap.sh` (lines 85-88) would do nothing on the
  `8.2.5.7` BusyBox; `ws_on()` writes the same four `/proc/sys/net` values before `ap.sh up` (read
  from `wifisync_mod.c`, not executed).

## Open questions

1. `libmpr.so` has `DT_TEXTREL`, and the literal that `ws_lit_r1` copies (`+0x008792B0`) carries
   `R_ARM_RELATIVE`; the same question for `+0x00869E30` in the captured file, and its effect on the
   trampoline in both builds, is left to a separate issue. Check:
   `llvm-objdump --dynamic-reloc artifacts/dumps/a6400-live-lib/libmpr.so | grep -E '^00869e30'`.
2. Where do the 44 bytes between the two `libInfraFsys.so` builds differ, and are the six Fsys
   bodies byte-identical to the captured ones (compare with the body hashes in section 3)?
3. Does the live `8.2.6.0` BusyBox have `printf`/`tee`? E0757 reports `busybox sha256sum` on the
   live body; the `8.2.5.7` applet table does not list `sha256sum`.
4. Does the older `bcm4339.bin` (CLM `9.10.50`) start a 5 GHz AP on channels 36/40/44/48? This
   needs a physical `8.2.5.7` body, like the open Phase 1 gate of E0698 on `8.2.6.0`.

## Reproduce

Commands from the repository root; the public updater is the single input. Windows users replace
`python` with `.\venv\Scripts\python.exe`. `fwtool.py` needs `pycryptodomex` and `pyyaml`.

```bash
shasum -a 256 Update_ILCE6400V200.exe      # ea460cbe...6b30a6, 314,230,712 bytes

# Skip the unpack if firmware/extracted_a6400 already holds this updater (libmpr.so 40a86215...).
git clone https://github.com/ma1co/fwtool.py fwtool.py      # git-ignored at /fwtool.py/
git -C fwtool.py checkout cdba742b73eed5981480c326aeb30033aabf0223
python -c "from tools.research.unpack_firmware import unpack; unpack('Update_ILCE6400V200.exe', 'firmware/extracted_a6400')"
LIB=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib

# Repository checks written against this package
python -m tools.research.wifisync_contracts                                  # checks=22 failed=0
python -m unittest tests.test_wifisync_contracts tests.test_wifisync_scripts # Ran 14 tests, OK

# Symbols, hook window, literal, callers
python -m tools.research.elf_symbols $LIB/libInfraFsys.so | grep -E ' Fsys_(Open|Read|Close|Stat|FindFirst|FindNext)$'
python -m tools.research.elf_symbols $LIB/libmpr.so | grep ConPutWriteStill  # 0x008791a5 304
python -m tools.research.bl_disasm dis 0x008791A4 0x10C --file $LIB/libmpr.so --base 0
python -m tools.research.bl_disasm hex 0x008792B0 0x4 --file $LIB/libmpr.so --base 0   # 7C D1 B2 00
python -m tools.research.bl_disasm xrefs 0x008791A4 --file $LIB/libmpr.so --base 0     # BL 0x0053A5CA
python -m tools.research.bl_disasm dis 0x0053A596 0x38 --file $LIB/libmpr.so --base 0
python -m tools.research.bl_disasm hex 0x0053A6CC 0xC --file $LIB/libmpr.so --base 0    # C3 A5 A3 00 F0 A5 A3 00 09 A6 A3 00
python -m tools.research.bl_disasm str "--- ProcCbWriteStill ---" --file $LIB/libmpr.so --base 0   # 0x00A3A5F0

# Sizes, FNV-1a(4 KiB), bytes at both builds' offsets
python - <<'EOF'
import struct
LIB = "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/"
def fnv(b):
    h = 2166136261
    for x in b:
        h = ((h ^ x) * 16777619) & 0xFFFFFFFF
    return h
for name in ("libmpr.so", "libInfraFsys.so"):
    d = open(LIB + name, "rb").read()
    print(f"{name}: size={len(d)} fnv1a_4096={fnv(d[:4096]):#010x}")
f = open(LIB + "libInfraFsys.so", "rb").read()
for off, n in ((0x1BF84, 6), (0x18588, 6), (0x18388, 8), (0x1A544, 6), (0x19478, 6), (0x19634, 6)):
    print(f"libInfraFsys+{off:#07x}: {f[off:off + n].hex()}")
m = open(LIB + "libmpr.so", "rb").read()
print(f"libmpr+0x869d24: {m[0x869D24:0x869D30].hex()}   (8.2.6.0 hook offset)")
print(f"libmpr+0x8791a4: {m[0x8791A4:0x8791B0].hex()}   (12-byte window)")
print(f"occurrences of the 12-byte window: {m.count(bytes.fromhex('2de9f0410d4600af04464049'))}")
lit = struct.unpack_from("<I", m, 0x8792B0)[0]
print(f"literal at +0x8792b0: {lit:#010x} -> {m[lit:m.index(0, lit)]!r}")
EOF
```

Expected output of the last block:

```text
libmpr.so: size=12740352 fnv1a_4096=0x7a4ed0d1
libInfraFsys.so: size=411548 fnv1a_4096=0x61e41f02
libInfraFsys+0x1bf84: 2de9f04f8946
libInfraFsys+0x18588: 2de9f04f0e46
libInfraFsys+0x18388: 7a492de9f0410546
libInfraFsys+0x1a544: 2de9f0410e46
libInfraFsys+0x19478: 2de9f0438846
libInfraFsys+0x19634: 53492de9f843
libmpr+0x869d24: 536a38609b1b9e4294bf384b   (8.2.6.0 hook offset)
libmpr+0x8791a4: 2de9f0410d4600af04464049   (12-byte window)
occurrences of the 12-byte window: 1
literal at +0x8792b0: 0x00b2d17c -> b'CbWriteStill ... errCd : '
```

Build and packaging checks (WSL or any Linux with `gcc-arm-linux-gnueabi`, `binutils-arm-linux-gnueabi`,
`python3`, `unicorn` and `pyelftools`; the package SHA-256 depends on the toolchain):

```bash
bash mods/wifisync/build_wsl.sh artifacts/tests/wifisync-build-8257 --target ilce_6400_8257
python3 mods/wifisync/test_wifisync_unicorn.py artifacts/tests/wifisync-build-8257 --target ilce_6400_8257
# checks=95 failures=0 skipped=0
unset MOD_TARGET
bash mods/wifisync/build_wsl.sh artifacts/tests/wifisync-build
python3 mods/wifisync/test_wifisync_unicorn.py artifacts/tests/wifisync-build --allow-skip
# checks=93 failures=0 skipped=2 without artifacts/dumps/a6400-live-lib/libmpr.so
```

## Boundaries

- Offline only. Both packages were built and checked in a Linux container (Unicorn core and
  packaging checks); no QEMU run, and WiFiSync has not run on a camera. No package is committed: the
  `ilce_6400_8257` package is for the maintainer to build and publish.
- `8.2.6.0` values are taken from the mod sources, not from the captured libraries.
- Whether a given body runs `8.2.5.7` or `8.2.6.0` is not visible in the menu (both show 2.00).
- E0698 abbreviates the `libInfraFsys.so` SHA-256 as `75f24fd0…db8c9af2c`; the full value is in the
  input table above.
