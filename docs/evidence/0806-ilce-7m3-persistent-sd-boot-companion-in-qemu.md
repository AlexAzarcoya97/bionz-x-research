# E0806 — ILCE-7M3 4.04 in QEMU `sony-a7m3`: the Mod Loader v2 SD boot companion (preload hook, card reader, new 4.04 worker) persists across cold boots, reads a SHA-256-pinned `MLV2.TAR` from the virtual SD card, runs a read-only diagnostic, and honours both kill switches and a clean uninstall; no kernel change is needed, but the install step and Mod Loader v2's guard remain unqualified on this body

Date: 2026-11-30. Offline only: QEMU on a macOS host with the 4.04 boot inputs of
[E0791](0791-qemu-peripherals-vmstate-five-devices.md), the virtual SD slot and `sd-attach` of
[E0805](0805-ilce-7m3-virtual-sd-slot1-mount-and-sd-staged-diagnostic.md). No camera, USB device,
physical SD card, service mode (Senser/Jiritsu) or real internal storage was involved: every write
went to a disposable qcow2 overlay of the emulator's eMMC image.

Labels: [C] confirmed by a run receipt, disassembly or emulation, [I] inference, [A] assumption.

## 0. Short answer

- [C] **Existing design reused.** The repository's persistence for ILCE-6400/6400A is user space, not a
  kernel patch ([E0681](0681-ilce-6400a-standalone-sd-boot-and-exfat-reader.md)): a freestanding
  `mlv2_sd_boot_hook.so` listed in `/etc/ld.so.preload` forks a detached worker from
  `/setting/mlv2_sd_boot.sh` when the process is `/usr/bin/im.elf`, uid 0 and
  `/setting/disable_sd_boot` is absent; the worker uses `mlv2_card_read.elf` (FAT32/exFAT on
  `/dev/mmca1`, 250:11) to extract a pinned `MLV2.TAR` and runs the guard. The one-time install
  writes `/setting` and `/etc` over authenticated Jiritsu service mode.
- [C] **4.04 boot surface (packaged rootfs + live guest).** `/sbin/init` 4.04 references
  `/setting/env.txt`, `/setting/mode/dmode`, `/setting/sen/smode`, `/usr/bin/bootin.elf` and
  `/usr/bin/launch_shell.elf` (the same hooks [E0418b](0418b-userspace-ld-preload-and-runtime-mounts.md)
  documents on the ILCE-6400). In the guest `/etc` and `/tmp` are `/dev/nflasha10` vfat rw, `/setting`
  is `/dev/nflasha2` vfat rw (`sync,dirsync`), the rootfs (`nflasha7`) and `/usr` (`nflasha15`) are
  ext2 ro, `/tmp_bt` is a read-only rootfs directory and the only tmpfs is `/tmp_network` (1 MiB).
  There is no `/etc/ld.so.preload` and no `/setting/mode`. BusyBox has `sha256sum`, `tar`,
  `timeout`, `mount`, `truncate`, `dd`, `xxd`.
- [C] **Kernel.** Nothing in the SD chain needs a kernel change: preload, tmpfs mount, block reads of
  `/dev/mmca1` and process discovery are stock. The only kernel-side piece in this area is Sony's
  `usb_extcmd.ko`, used by the native USB debugger, not by the SD chain; the 4.04 module
  (`e9ab051a…`, normalized `591d4eff…`, E0789) matches no qualified body.
- [C] **Built for 4.04 without ARM binutils.** `sd_boot_hook.c` (`-DMLV2_TARGET_ILCE6400A`, matches
  `/usr/bin/im.elf`, the 4.04 path) and `card_read.c` (`-DMLV2_BARE_ARM`) compiled unchanged with
  host clang (`--target=armv7a-linux-gnueabi`) and linked by a local single-object linker
  (DT_INIT instead of `.init_array`; REL32/CALL/MOVW/MOVT relocations). Unicorn runs of both
  binaries with simulated system calls reproduce the source logic: the hook acts only for
  `/usr/bin/im.elf`, stops at the disable flag, and execs `sh /setting/mlv2_sd_boot.sh` after a
  double fork and `setsid`; the reader extracts `MLV2.TAR` byte-exact from partition 1 of a FAT32
  card image and returns 1 for `MLV2.OFF` or a missing archive.
- [C] **New 4.04 worker** (`tools/native_camera/mlv2/sd_boot_ilce7m3.sh`): the E0681 flow up to the
  archive check, with a tmpfs it mounts at `/tmp_bt` (4 MiB, mode 0700) and the guard step replaced
  by one read-only member, `diag`, run once under `timeout 8`.
- [C] **QEMU persistence runs** (one overlay through all runs): install from an installer card into
  `/setting` + `/etc/ld.so.preload` with per-file SHA-256 checks; files survive the next cold boots;
  on a cold boot with the package card `im.elf` (PID 158) loads the hook, the worker (PID 160,
  parent 1) logs `A7M3_SD_READY`, `card.tar: OK`, the diagnostic line and `A7M3_SD_DIAG_RC=0`;
  ejecting the card over QMP logs `A7M3_SD_PACKAGE_UNAVAILABLE`; the UI keeps running (first-boot
  language screen, E0797). `MLV2.OFF` on the card: `PACKAGE_UNAVAILABLE rc=1`, nothing extracted.
  `/setting/disable_sd_boot`: no worker, no `/tmp_bt` mount, no receipt. No card: `rc=3` after the
  retries. Uninstall restores the stock `/etc` and `/setting` listings; the next boot has no
  preload, no tmpfs and no worker.
- [I] **Physical boot semantics.** The 4.04 command line carries `warm.mode=2`; on the ILCE-6400
  the bootloader restores `im.elf` from DDR self-refresh at power-on, so `/etc/ld.so.preload` is not
  applied to it then (hardware-live C38, E0084). If the a7 III behaves the same, the hook runs only on
  a cold boot (for example after the battery is reinserted) and the worker then lives on across
  suspend/resume. Not verified on an a7 III.

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| QEMU | 11.1.3 + overlay at `fd2ca631`, binary `df635ee5…` |
| `/sbin/init` (nflasha7) | packaged 4.04 rootfs (strings listed above) |
| `usb_extcmd.ko` (nflasha15 `/kmod`) | `e9ab051a9214879f6450f87775497564e73ab43c73090cc6003cd27e59191829` |
| Hook built from `sd_boot_hook.c` (`MLV2_TARGET_ILCE6400A`) | 1,024 B, `83e395c54567d011d9a986439679dd98a34a907720e13d16824ad20d95ffd717` |
| Reader built from `card_read.c` (`MLV2_BARE_ARM`) | 5,360 B, `6e2539e52d4b148c1d657882862094bb4a5bc4315e074119936fe47b539cfc2f` |
| Worker `sd_boot_ilce7m3.sh` with `set -- <digest>` | 3,135 B, `9c75d38645d2d3cacb2222a027fef5d1cd264f266d0a367b78a6d404d6bb02aa` |
| `MLV2.TAR` (USTAR, member `diag` = the E0805 read-only diagnostic, 165 B) | 10,240 B, `b27f699cb9afca1151d68030b05d8b23d16e578f8997ca4f0be6fb9d82ccd9e2` |
| Cards (4 GiB SDHC FAT32, `create_sdhc_fat32_image`) | installer `914be6da…` (INSTALL/ + MLV2.TAR), kill-switch `646faa50…` (MLV2.TAR + MLV2.OFF), no package `824764c7…` |

Compiler flags: `--target=armv7a-linux-gnueabi -mfloat-abi=soft -march=armv7-a -O2 -ffreestanding
-fno-builtin -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-stack-protector -Wall -Wextra
-Werror` (`-fPIC` for the hook, `-fno-pic` and an ARM `struct stat64` header for the reader). The
binaries and the local linker are not committed; `build_wsl.sh` stays the reference build. The
worker hash is that of the run copy, whose header comment still carried this record's working
numbers (`E0802/E0803`); renumbering to E0805/E0806 changed only that comment.

## 2. Runs (cold boots, run.sh options of E0805 with `SD_SLOT`-equivalent empty slot, card attached 8 s after start)

| Run | Card | Step | Result |
| --- | --- | --- | --- |
| run118 | none | discovery | mounts, `/etc`, `/setting`, applets as in section 0 |
| run119 | installer | console install (dd from `/dev/mmca`, `truncate`, `sha256sum -c`) | 3 × `OK`, preload line written; later commands in the same shell unaffected |
| run120 | none | `chmod 755` of reader and worker (vfat created them 0644) | files present after reboot |
| run121 | installer | persistent boot, eject at 225 s | `READY`, `card.tar: OK`, diagnostic, `DIAG_RC=0`, then `PACKAGE_UNAVAILABLE` |
| run122 | kill switch | boot; then create `/setting/disable_sd_boot` | `PACKAGE_UNAVAILABLE rc=1` |
| run123 | installer | boot with the flag; then remove it | no worker, no `/tmp_bt` tmpfs, no receipt |
| run124 | none | boot; then uninstall | `PACKAGE_UNAVAILABLE rc=3`; stock listings after removal |
| run125 | none | boot after uninstall | no preload, no tmpfs, no worker |

## 3. Findings kept for the port

- `card_read.c` defines `O_NOFOLLOW` as `00400000`; on ARM that bit is `O_LARGEFILE` and
  `O_NOFOLLOW` is `0100000`, so the `open` of `/dev/mmca1` does not refuse a symbolic link
  (observed flags `0o404000`). The block-device and rdev checks after `fstat64` still apply. Not
  changed here because verified builds pin the reader's hash.
- `/tmp_bt` must be mounted by the worker on this body (the ILCE-6400A worker only falls back to it).
- vfat on `/setting` stores the POSIX mode bits given at creation; the installer must `chmod` the
  reader (run119 left it 0644).
- `/dev/mmca1` exists as a static node without a card; the reader then fails with status 3.

## 4. Assumptions and limits

- [A] The emulated cold boot execs `im.elf` through `bootin.elf`; the real camera's warm resume path
  is not emulated (section 0, [I]).
- The install was done from the guest's root console in the disposable overlay. On a physical a7 III
  no qualified write path to `/setting` and `/etc` exists: the ILCE-6400A installer uses Jiritsu
  service mode, which this body has not qualified and the owner's rules exclude.
- The diagnostic only proves that code staged on the card runs in the guest after a SHA-256 check.
  Mod Loader v2's guard, shim and core are not ported to 4.04 (E0805 section 5), so no SMOD v2 mod was
  loaded.

## 5. Next boundary

1. Mod Loader v2 for 4.04 (resolve `open_item`, `core.c` offsets, ARM build), then replace `diag` with
   `guard check` / `guard install` in the worker and repeat runs 121–125 with a SMOD v2 diagnostic.
2. A qualified, reversible install path for this body (owner decision; none exists).
3. Confirm the cold-boot versus warm-resume behaviour of `im.elf` on an a7 III with a read-only
   observation once a qualified read path exists.
