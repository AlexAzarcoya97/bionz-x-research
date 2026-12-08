# E0866: ILCE-7M3 4.04 real body. The slot 2 card reader works; boots, including after a battery pull, resume a warm-boot image, so an `/etc/ld.so.preload` loader never reaches `im.elf`

Date: 2026-12-07/08. Body: one physical ILCE-7M3 on firmware 4.04, driven by its owner.
- **Transport:** the E0811 Jiritsu RAM route (`tools/research/run_a7m3_ram_test.py` sequence).
- **Reading results:** a read-only `GET_FILE2` reader fetched each worker's report from `/tmp_bt`.
- **Permissions:** the owner approved every camera command individually.
- **Not used:** flashing, `/dev/mem`, and the USB debugger.

Labels: [C] confirmed by a camera receipt or a QEMU run, [I] inference, [A] assumption, [O] owner statement.

> **Revision history.**
> 1. The first version concluded that a battery pull resumes a warm-boot image, but the boot it relied on had
>    **no** battery pull. The owner had not restarted the camera at all ([O]).
> 2. The second version therefore withdrew that conclusion.
> 3. This version adds a dedicated probe on the stock body right after an owner-confirmed battery pull
>    (section 3, step 8). It shows the same warm-boot-image resume, so the conclusion now rests on a matching
>    observation.

## 0. Short answer

- [C] **Slot 2 is readable from Linux.** On this body the card in SLOT 2 (controller `mmc0`) is `/dev/mmca1`
  (250:11, kernel names `mmca10`/`mmca10p1`). Raw `dd` reads of sectors 0, 1 and 2048 return data;
  sector 0 starts `eb 76 90 "EXFAT   "`.
  - The Slot 1 card (UHS-II, `mmc-pci`) is `/dev/mmcb1`. With the card in slot 2, `/dev/mmcb1` gives ENXIO.
  - An earlier read with the card in slot 1 gave EIO on raw reads.
  - This narrows the `card_read.c` comment from PR #1253: the reader works on this body when the card is in slot 2.
- [C] **The repository card reader works on the real body.** `mlv2_card_read.elf` was built from
  `tools/native_camera/mlv2/card_read.c` at `76e5cd24` (13,888 B, SHA-256 `4adce4da…`) and inserted into an
  E0811 RAM pack.
  - It found and extracted a 901,120 B `MLV2.TAR` from the root of an exFAT card in slot 2.
  - The guard installed, and the seventh **Mods** tab appeared (owner observation).
  - This is the first real-body confirmation of the E0681/E0806 card path on an ILCE-7M3.
- [C] **A persistent preload install completes cleanly:**
  - `/setting/mlv2/lib/hook.so` (the E0806 hook, im.elf-only), a worker, a pinned backup `MLV2.TAR` and the
    card reader were written;
  - read-only `dosfsck -n` passed on `/setting` (`nflasha2`) and `/etc` (`nflasha10`) before and after
    (rc=0, 847 → 785 free clusters);
  - an `LD_PRELOAD` test load mapped the hook, and only then was `/etc/ld.so.preload` written;
  - the installer reported `INSTALL_DONE`.
- [C] **A battery pull resumes a warm-boot image.** On the stock body, about 33 s after an owner-confirmed
  battery pull ([O]; the camera was switched off with the power switch first, then the battery was removed):
  - `/proc/uptime` read 33 s and `/tmp_bt` was empty;
  - `dmesg` showed `[LIRO]: liro resume (WBI)`, `PM: resume of devices complete` and
    `Restarting tasks ... done.`;
  - `bootin.elf`, `ash` and `im.elf` had the same pids (155, 162, 163) and start ticks (95, 101, 102) as on
    every other boot observed.

  [I] The firmware restores a stored image of user space. `im.elf` is never executed again, so a preload line
  written after the image was made never reaches it. The empty tmpfs and the reset uptime show that the
  restored image predates every tmpfs this work created.
  - The switch-off just before the pull did not save the running state: `/tmp_bt`, mounted by the previous
    uninstall run in that session, was gone.
  - [A] A pull with the camera switched on was not tested separately. It ends in the same power loss.
- [C] **The boot after the install was the same kind of resume.** The owner did not restart the camera
  ([O]). [I] It most likely went to sleep on its own (power save or USB disconnect) and was woken.
  - On that boot `/tmp_bt` was empty and uptime read 163 s.
  - `dmesg` showed `PM: Waking up from system sleep` and `liro resume (WBI)`.
  - `im.elf` was pid 163, tick 102, and its `maps` had no `/setting` mapping.
  - The only process mapping `hook.so` was the probe's own `sh`: processes created after the resume read
    `/etc/ld.so.preload`, and the hook returns at once outside `im.elf`.
  - No worker receipt and no `/etc/mlv2_fails` existed.
- [C] **Uninstalled in two passes.**
  - Pass 1 removed the preload line and every file not in use, and left `lib/hook.so`, which its own `sh` had
    mapped (`UNINSTALL_PARTIAL`).
  - After a battery pull, pass 2 removed `/setting/mlv2` (`UNINSTALL_DONE`).
  - The body is back to its stock files.

## 1. What this changes

- [C] **E0806 (QEMU) and E0681 (ILCE-6400A, QEMU) show persistence only across QEMU cold boots.** QEMU runs
  `/sbin/init` from scratch on every start. The real ILCE-7M3 4.04 resumes its warm-boot image after a power
  cycle, after sleep and after a battery pull.
  - A user-space preload loader therefore does not load on this body, as installed here.
  - [I] The same may hold for other bodies with LIRO WBI, including the ILCE-6400/6400A, whose
    physical SD boot is still unverified (E0681).
- [I] **A preload line would act only on a boot that builds a new image.** That means a boot where the WBI
  is absent or invalid.
  - If such a boot happens while the line exists, the hook, the worker and possibly a guard-installed
    `im.elf` would run before the new image is taken, and could be captured inside it.
  - When the firmware takes or rebuilds the image is not mapped. Treat this as an open risk.
- [C] **Kit refusal rule.** A RAM kit refuses to run while `/tmp_bt` is still mounted from an earlier kit in
  the same image session.
- [I] **Lead, not tried:** the ZV-E10 notes (`research/zve10/research/firmware/yuy2_transport_v37_event_yc/`
  and `docs/archive/agents/STATE.md`) document native WBI sysfs controls (`image_drop`, `image_mode`) and a
  backed-up WBI partition. Map the 4.04 equivalents offline before any persistent design.

## 2. Inputs and tools

| Item | Identity |
| --- | --- |
| Card reader in the RAM pack and installer | `mlv2_card_read.elf` 13,888 B, SHA-256 `4adce4dae4e1e6c1fdc25b36071ce9f8f0b72a6dcef40a495ad9cfad92ba9c26a` (from `card_read.c` at `76e5cd24`) |
| Read-only slot survey worker (local) | SHA-256 `3d45e010…`: `/proc`, `/sys`, `/dev` listings, `dmesg`, three 512 B `dd` reads per node |
| Persistent installer libJit (local, not published) | 7,288 B, SHA-256 `9d7a8ba8b186cb850a9a2e7977f7d6ec35ddba62839e281304351315f63c14c7`; bundle 931,840 B `557f8873…` |
| Preload hook | E0806 `hook_persist` build, 984 B, SHA-256 `ca428bf6…` (exits after one `readlink` unless `/usr/bin/im.elf`, uid 0) |
| Resume probe | `tools/native_camera/mlv2/probe_wbi_resume_ilce7m3.sh` (this change), libJit 2,808 B `6f2383553b262d19b296e1043059a838b08f25eb286879bbfd54445352b1d50a` |
| Uninstaller libJit (local) | 3,824 B, SHA-256 `d4d990f4dfe81c93f7929975f2926b71a412efab50d6b8d3f4bfee0820907688` |

**Why the installer is not published:** the route does not load on this body. A tool that writes
`/etc/ld.so.preload` while the WBI rebuild behaviour is unmapped would invite the risk described in section 1.

Its safety design was QEMU-verified. It is described here so it need not be rediscovered:
- the hook alone in a directory that is never written after install;
- every file written as `.new`, checked, then moved into place;
- a fail counter in `/etc`, not on the hook's partition (three failed boots create `disable`);
- a read-only `dosfsck -n` gate before writing;
- an `LD_PRELOAD` test load before the preload line is written.

## 3. Sequence and observations (UTC 2026-12-08, host clock)

1. **Slot survey (read-only).** `/proc/partitions` listed `250 10 mmca10` and `250 11 mmca10p1`
   (124,852,224 blocks).
   - `/dev/mmca1` sectors 0, 1 and 2048 read with rc=0. Sector 0 is an exFAT boot sector.
   - `/dev/mmcb1` and `/dev/mmcb`: `No such device or address`.
2. **RAM pack with the card reader (owner run).**
   - First attempt: the kit exited because `/tmp_bt` was still mounted by the survey.
   - After a battery pull: the Mods tab appeared, loaded from `MLV2.TAR` on the slot 2 card.
3. **Install** at 01:37:05 (uptime 126–141 s). Report lines:
   - `dosfsck rc=0` (twice per partition);
   - `bundle.tar: OK`;
   - six `…: OK` lines after `drop_caches`;
   - `test load OK`;
   - `INSTALL_DONE`.
4. **01:38:33:** the install report was readable.
5. **01:42:26:** no restart by the owner ([O]), yet the install report was gone and there was no worker
   receipt.
6. **Probe** at 01:44:37 (uptime 163 s, `tmp_bt_was_mounted=no`). The findings are listed in section 0.
7. **Uninstall.**
   - Pass 1, at uptime 373 s: `UNINSTALL_PARTIAL`.
   - Battery pull, then pass 2 at 01:50:34 (uptime 41 s): `UNINSTALL_DONE`.
8. **Battery-pull probe on the stock body** at 02:06:57. The owner switched the camera off, removed the
   battery, refitted it and powered on ([O]):
   - uptime 33 s, `tmp_bt_was_mounted=no`, no `/etc/ld.so.preload`;
   - `dmesg`: `liro resume (WBI)`, `PM: resume of devices complete after 1.100 msecs`,
     `Restarting tasks ... done.`;
   - processes: `im.elf` pid 163 at tick 102, `bootin.elf` 155 at 95, `ash` 162 at 101.

## 4. QEMU lessons kept

These came from runs on disposable qcow2 overlays, before the hardware step:
- [C] **Deleting a mapped `hook.so` on vfat** keeps its clusters until the last unmap. A power cut then leaves
  lost clusters (`dosfsck -n` rc=1, "Reclaimed 3 unused clusters"). The uninstaller therefore leaves in-use
  files for a second pass after a battery pull.
- [C] **Overwriting a preloaded library in place** faults processes that already map it. Replace it only
  with `mv`.
- [C] **A truncated preloaded hook** makes `bootin.elf` fault. Sony's exception monitor then reboots the
  camera into a loop with no `im.elf` and no USB. Never write the hook while the preload line exists.

## 5. Next boundary

- **Map the 4.04 WBI offline:**
  - the kernel image driver and its sysfs (`image_mode`, `image_drop` or equivalents);
  - when the image is taken (first boot after a firmware update? a settings reset?) and what invalidates it;
  - where the image lives in flash.
- **Find a user-space entry point that runs after every resume,** or accept the RAM route.
- **Until then:** the E0811 RAM route with `MLV2.TAR` on the slot 2 card is the verified way to load mods on
  the ILCE-7M3 4.04, and it must be repeated after every battery pull.
