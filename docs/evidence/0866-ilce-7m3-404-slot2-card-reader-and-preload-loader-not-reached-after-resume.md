# E0866: ILCE-7M3 4.04 real body. The slot 2 card reader works; a preload loader installed in a session was not reached after a system-sleep resume (battery-pull behaviour untested)

Date: 2026-12-07. Body: one physical ILCE-7M3 on firmware 4.04, driven by its owner.
- **Transport:** the E0811 Jiritsu RAM route (`tools/research/run_a7m3_ram_test.py` sequence).
- **Reading results:** a read-only `GET_FILE2` reader fetched each worker's report from `/tmp_bt`.
- **Permissions:** the owner approved every camera command individually.
- **Not used:** flashing, `/dev/mem`, and the USB debugger.

Labels: [C] confirmed by a camera receipt or a QEMU run, [I] inference, [A] assumption, [O] owner statement.

> **Correction (same day, before review):** the first version of this record said that a battery pull resumes
> a warm-boot image. That is withdrawn. The owner states that the battery was **not** removed between the
> install and the probed boot ([O]). The probed boot was most likely a power-switch cycle. What a real battery
> pull does with a preload line present is **untested** on this body.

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
- [C] **A persistent preload install completes cleanly.** A one-time installer, run over the same RAM route,
  did the following:
  - wrote `/setting/mlv2/lib/hook.so` (the E0806 hook, im.elf-only), a worker, a pinned backup `MLV2.TAR` and
    the card reader;
  - passed read-only `dosfsck -n` on `/setting` (`nflasha2`) and `/etc` (`nflasha10`) before and after
    (rc=0, 847 → 785 free clusters);
  - test-loaded `hook.so` with `LD_PRELOAD` in one throw-away process (mapped `r-xp`), and only then wrote
    `/etc/ld.so.preload`;
  - reported `INSTALL_DONE`.
- [C] **The next boot was a system-sleep resume, and the hook was not reached.** A read-only probe
  (`probe_wbi_resume_ilce7m3.sh`) on that boot found the following:
  - `dmesg` shows `PM: Waking up from system sleep`, `[LIRO]: liro resume (WBI)`, `PM: resume of devices
    complete` and `Restarting tasks ... done.`
  - `im.elf` is pid 163 with start time 102 ticks. Its `maps` (787 lines) contain `ld-2.11.2.so` but no
    `/setting` mapping.
  - The only process mapping `hook.so` was the probe's own `sh`. Processes created after the resume do read
    `/etc/ld.so.preload`, and the hook returns at once outside `im.elf`.
  - `/etc/mlv2_fails` was absent, `/tmp_bt/mlv2` was absent, and `/etc/ld.so.preload` and `/setting/mlv2`
    were intact.
  - [I] A resume does not re-execute `im.elf`, so a preload line can only take effect at a boot that starts
    user space from scratch. This matches the known `warm.mode=2` power-switch behaviour.
- [C] **Uninstalled in two passes.** The first pass wrote `disable`, removed the preload line and removed
  every file not in use. It left only `lib/hook.so`, which the uninstaller's own `sh` had mapped
  (`UNINSTALL_PARTIAL`).
  - After a **real battery pull** ([O]), the second pass removed `/setting/mlv2` (`UNINSTALL_DONE`, uptime 41 s).
  - The body is back to its stock files: no `/etc/ld.so.preload`, no `/setting/mlv2`, no `/etc/mlv2_fails`.
  - That boot was not probed for resume markers, and the preload line was already gone.

## 1. What this changes, and what it does not

- [C] **E0806 (QEMU) and E0681 (ILCE-6400A, QEMU) show persistence only across QEMU cold boots.** On
  hardware, a power-switch cycle resumes the running system and does not reach a newly preloaded hook.
- [A] **Open question: does a battery pull start user space from scratch?**
  - If it does, the preload route may still work after a battery pull, as in QEMU.
  - If it also resumes a stored image ("WBI"), the route cannot work.
  - Neither was observed: no boot after a battery pull was probed while the preload line existed.
- [C] **Unexplained: the install report was gone after the probed boot.** Its tmpfs (`/tmp_bt`) was gone, and
  `/proc/uptime` read 163 s about 7.5 min after the install (which read 126–141 s).
  - So the cycle was not a plain DDR self-refresh suspend of the whole system.
  - The kernel's suspend/WBI path must be mapped before timing or uptime are used to tell boot kinds apart.
- [C] **Kit refusal rule.** A RAM kit refuses to run while `/tmp_bt` is still mounted from an earlier kit
  in the same session.
- [I] **Lead, not tried:** the ZV-E10 notes (`research/zve10/research/firmware/yuy2_transport_v37_event_yc/`
  and `docs/archive/agents/STATE.md`) document native WBI sysfs controls (`image_drop`, `image_mode`) and a
  backed-up WBI partition.
  - If such an image can be rebuilt with a preload line present, the hook and its worker could be captured
    inside it.
  - Map this offline before any persistent design.

## 2. Inputs and tools

| Item | Identity |
| --- | --- |
| Card reader in the RAM pack and installer | `mlv2_card_read.elf` 13,888 B, SHA-256 `4adce4dae4e1e6c1fdc25b36071ce9f8f0b72a6dcef40a495ad9cfad92ba9c26a` (from `card_read.c` at `76e5cd24`) |
| Read-only slot survey worker (local) | SHA-256 `3d45e010…`: `/proc`, `/sys`, `/dev` listings, `dmesg`, three 512 B `dd` reads per node |
| Persistent installer libJit (local, not published) | 7,288 B, SHA-256 `9d7a8ba8b186cb850a9a2e7977f7d6ec35ddba62839e281304351315f63c14c7`; bundle 931,840 B `557f8873…` |
| Preload hook | E0806 `hook_persist` build, 984 B, SHA-256 `ca428bf6…` (exits after one `readlink` unless `/usr/bin/im.elf`, uid 0) |
| Resume probe | `tools/native_camera/mlv2/probe_wbi_resume_ilce7m3.sh` (this change), libJit 2,808 B `6f2383553b262d19b296e1043059a838b08f25eb286879bbfd54445352b1d50a` |
| Uninstaller libJit (local) | 3,824 B, SHA-256 `d4d990f4dfe81c93f7929975f2926b71a412efab50d6b8d3f4bfee0820907688` |

**Why the installer is not published:** its behaviour after a battery pull and around a rebuilt warm-boot image
is unverified.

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
   - First attempt: the kit exited because `/tmp_bt` was still mounted by the survey from the same session.
   - After a battery pull: the Mods tab appeared, loaded from `MLV2.TAR` on the slot 2 card.
3. **Install** at 01:37:05 (uptime 126–141 s). Report lines:
   - `dosfsck rc=0` (twice per partition);
   - `bundle.tar: OK`;
   - six `…: OK` lines after `drop_caches`;
   - `test load OK`;
   - `INSTALL_DONE`.
4. **01:38:33:** the install report was readable. Linux had not restarted.
5. **Owner cycle without a battery pull ([O]). 01:42:26:** the install report was gone, and there was no
   worker receipt.
6. **Probe** at 01:44:37 (uptime 163 s, `tmp_bt_was_mounted=no`). The findings are listed in section 0.
7. **Uninstall.**
   - Pass 1, at uptime 373 s: `STEP1`, `STEP2 preload line removed`, five files removed,
     `UNINSTALL_PARTIAL`.
   - Battery pull, then pass 2 at 01:50:34 (uptime 41 s): `STEP3`, `UNINSTALL_DONE`.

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

- **Read-only, stock body, no install:** after a real battery pull, run the probe and record:
  - whether `dmesg` shows `Waking up from system sleep` / `liro resume (WBI)` or a full boot log;
  - `im.elf`'s pid and start tick;
  - the uptime.

  This decides whether a battery pull starts user space from scratch.
- **Offline:** map the 4.04 suspend/WBI path:
  - the kernel image driver and its sysfs (`image_mode`, `image_drop` or equivalents);
  - when the image is taken and what invalidates it;
  - whether a firmware update rebuilds it.
- **Until then:** the E0811 RAM route with `MLV2.TAR` on the slot 2 card is the verified way to load mods on
  the ILCE-7M3 4.04.
