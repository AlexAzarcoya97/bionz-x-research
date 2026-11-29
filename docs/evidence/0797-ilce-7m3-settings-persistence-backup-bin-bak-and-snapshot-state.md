# E0797 — ILCE-7M3 4.04 settings across boots in QEMU `sony-a7m3`: the first-boot wizard's choices stay in RAM because no save path completes; backup.ko's Backup.bin/.bak rule, snapshot state for rule windows, and two run.sh fixes

Date: 2026-11-29. Offline only: QEMU on a macOS host, boot inputs built from the public 4.04
updater package. No camera, USB device, SD card or service mode was involved. Follows
[E0796](0796-ilce-7m3-live-view-idt-register-readback.md).

Labels: [C] confirmed by a run receipt, disassembly or test, [I] inference, [A] assumption.

## 0. Short answer

- [C] After the first-boot wizard (E0794), the firmware does not write the wizard's choices to
  `/setting`. Early in every boot, backup.ko saves one `/setting/Backup.bak` (save count 1).
  The wizard then changes 18 more backup units in RAM, and none of them reach the disk. A reboot
  on the kept eMMC therefore shows the Language menu again, even when the newer `Backup.bak` is
  preloaded (run52).
- [C] On the camera these RAM changes are saved by backup.ko's kernel suspend/shutdown hooks.
  The power lever (`sendkey power`) only takes the application to `ActionModelSuspend` /
  `ActionSendPowerOffOk` (run54); the kernel never suspends. A declared stimulus,
  `echo warm > /sys/power/state` on the guest console (the string im.elf writes), suspends the
  kernel, which then stops in `UDIF: suspend start: hdmi` before backup.ko runs (run55, run56,
  run60, run61). This is the next boundary.
- [C] Usable now: a QEMU snapshot taken on the shooting screen resumes the stock shooting screen
  with live view and the full OSD 8 s after `loadvm` (run60). The first such resume (run58)
  faulted again at `0x637C6B6E`, because the rule windows' stored words, including the
  `idt-reg-readback` flags, were not part of the snapshot. They now are.
- [C] Two `run.sh` fixes:
  - a reused `PERSIST_EMMC_OVERLAY` now reads back the whole 20 MiB `/setting` partition;
    before, it read only 4 MiB;
  - `SNAPSHOT_OVERLAY` now works with macOS `cp`.
- `BACKUP_PICK_NEWER=1` preloads `Backup.bin` or `Backup.bak` by backup.ko's own load rule.

## 1. Inputs and tools

| input | SHA-256 |
| --- | --- |
| `kmod/backup.ko` (4.04, `0700_part_image/dev/nflasha15`) | `2d26bbdfdf06c53b5ce4caac438484bad8e1f4205cd9cdbab71531115790167e` |
| `setting/Backup.bin` of the packaged `/setting` (save count 0) | `e85849b28e87a7cdd4fc3baab91fb968a3bbf1ce498e377fc111c2c9b30bbce2` |
| `qemu-system-arm` with this change (QEMU 11.1.3 + overlay) | `6b95d96305ccbf27c8e49e202ea75feb0b23bc691665cf2951a1c6831c2d3078` |

Boot inputs and options are the E0796 run51 set (`IDT_REG_READBACK=1`, no `DFE_DRAM_MR8`), with
the scripted wizard of E0794. Runs before the snapshot change (run52–run58) used the E0796
binary (`877295ee…`). Backup images were read from the closed qcow2 overlays (`qemu-img dd`,
mtools) and from guest RAM (`pmemsave` of PA `0x02E80000`, `0x119AD4` bytes). Proprietary
inputs, receipts and screenshots stay outside Git.

## 2. backup.ko: how Backup.bin and Backup.bak are chosen [C]

Static reading of the 4.04 `backup.ko`:

- **Header fields** (getters `Data_GetCookie`, `Data_GetWriteComp`, `Data_GetChecksum`,
  `Data_GetCount`):
  - `+0x04` cookie: `Data_CheckIn` writes `0xAAAAAAAA`, `Data_CheckOut` writes 0;
  - `+0x08` write-complete;
  - `+0x20` checksum;
  - `+0x2C` save count.
- **Loading.** `backupfile_load` (`.text 0x4770`) reads both files: `Backup.bin` first (pointer
  at `.bss+0x3C+0x80`), `Backup.bak` second (inline path at `+0x40`). It then calls
  `Data_check(bin, bak, 0)` (`0x3E04`):
  - a header is valid when its cookie is `0xAAAAAAAA` (the write-complete word is checked only
    when the third argument is non-zero);
  - a strictly higher `Backup.bin` count wins when that header is valid;
  - otherwise `Backup.bak` wins when valid, and `Backup.bin` is the fallback;
  - the log strings are `Data_check[bin]`, `Data_check[bak]` and `Data_check[NG]`.
- **Saving.** `backupfile_save` (`0x48BC`) writes to the file not loaded last (`+0x84`), with
  the count incremented. The open flags are `0x101041` (`O_WRONLY|O_CREAT|O_SYNC`), so a
  completed save is on disk.
- **Callers of the save routines:** `Backup_sync_all`, `backup_suspend`, `backup_shutdown` and
  `backup_exit`.
  - `backup_suspend` (`0xF4`) skips the save when `Backup_save` is 0, or when the boot factor
    it requests is 2 (`Backup is not saved (SSBI)`).
  - The a7 III init loads the module with only `Backup_load=0`, so `Backup_save` keeps its
    default of 1.

In the emulator `run.sh` plays the bootloader, which loads `Backup.bin/.bak`
(`LBK:[START]load Backup.bin/.bak ROM`, E0415). [A] Its choice is assumed to follow the same
rule as backup.ko.

## 3. What the firmware writes [C]

| file / image | save count | checksum valid | vs packaged `Backup.bin` |
| --- | --- | --- | --- |
| `Backup.bak`, wizard runs run34–run53 | 1 | yes | 19 units differ (run48 and run51 differ only in unit `0x13E0024`) |
| RAM after the wizard (run53 `bkram-a`/`b`) | 1 | no (header still holds the `.bak` checksum) | 18 further units differ from that `.bak` |

- Every run that reached the wizard has a `Backup.bak` and a `gps/` directory. run40, run42
  and run43, which stopped before the wizard, have neither.
- The packaged `Backup.bin` is never rewritten.
- Unit `0x1071977` reads 0 in `Backup.bin`, 1 in `Backup.bak`, and 0 again in RAM after the
  wizard. [I] It is a candidate "initial setup pending" flag.
- Units were decoded with the BK4 descriptor tables (`src/a6400/execution/backup_service.py`).

## 4. Runs

| run | start | stimulus after the wizard | result |
| --- | --- | --- | --- |
| run52 | run51's overlay, `BACKUP_PICK_NEWER=1` (preloads `Backup.bak`, count 1) | none | Language menu at 120 s and 360 s; no new save |
| run53 | fresh, kept overlay | none (RAM dumps) | RAM ≠ `.bak` (section 3) |
| run54 | fresh | `sendkey power 150` (power lever OFF) | LOGB `ActionModelSuspend`, `ActionSendPowerOffOk`; no kernel suspend; no new save |
| run55 | fresh | console `echo warm > /sys/power/state` at 430 s | `PM: Syncing filesystems`, freezing, `Suspending console(s)`; no new save |
| run56 | same, `EXTRA=no_console_suspend` | same | stops at `UDIF: suspend start: hdmi` (after `cec`); no new save |
| run57 | fresh | HMP `savevm wiz` on the shooting screen | snapshot written (E0796 binary) |
| run58 | `loadvm wiz` of run57 | — | `liro-kliro_80` fault at `0x637C6B6E` 0.9 s after resume |
| run59 | fresh, new binary | `savevm wiz` | snapshot written |
| run60 | `loadvm wiz` of run59 | console `warm` at 20 s | no fault; shooting screen with bars and full OSD at 8 s; kernel suspend stalls; PC samples mostly in idle `0x6011A4DC`, one in av-cam |
| run61 | same | same, 12 register samples at 30–52 s | 36 of 48 CPU samples in idle; the others are scattered av-cam (liro) and kernel addresses |

- [C] `hdmi_task_suspend` (`hdmi.ko 0xCC84`) sends a synchronous message with
  `osal_snd_sync_direct` to queue `0x00910040`.
- [I] The stall is a reply that never comes: from a frozen user task, or from an unmodelled
  HDMI state. The owner of that queue is not identified.
- **Superseded by [E0798](0798-ilce-7m3-warm-suspend-hdmi-tx-worker-self-deadlock-and-lwaitstat.md).**
  `0x00910040` is a generic osal service whose callback `osal_snd_sync_direct` calls directly,
  so it is not where the suspend waits. Live kernel stacks show an HDMI TX worker self-deadlock
  after 21 `oLWAITSTAT` (`0xF292C160`) retries; opt-in `hdmi-lwaitstat` removes it.

## 5. Changes

- **`sony_a6400.c`.** Every `Cxd90045F292` rule window registers a `cxd90045-f292` vmstate
  section. Instance ids follow creation order, because two windows share `0xF2931000`. The
  section holds:
  - the stored words;
  - when `idt-reg-readback` allocated them, the per-word "written" flags (subsection
    `cxd90045-f292/written`).
- **`tools/research/qemu_media.py`.** `select_setting_backup` implements the section 2 rule.
  `extract-setting-backup --pick newer` uses it and reports the source file and save count.
- **`run.sh`:**
  - a reused overlay is read back as the whole `/setting` partition: `qemu-img dd` counts input
    blocks from the start of the image, so `count` is now `(SET_OFF + SET_LEN) >> 20`;
  - `BACKUP_PICK_NEWER=1` passes `--pick newer`;
  - the `SNAPSHOT_OVERLAY` copy falls back to plain `cp` when `--reflink` is unknown (BSD/macOS).

## 6. Tests and checks

- `tests/test_qemu_a7m3_liveview_prereqs.py`:
  - `test_snapshot_state_carries_written_words`: QEMU A writes `+0x17C4`/`+0x17C0` and
    migrates to a file; QEMU B loads it with `-incoming` and reads them back. The never-written
    `+0x0000` still reads 0.
  - `RunShSettingPersistenceTests`: the `/setting` length, the `BACKUP_PICK_NEWER` mapping and
    the `cp` fallback.
  - 17/17 tests in the file pass.
- `tests/test_qemu_media.py`: the extractor test covers the selector, including higher count,
  tie, invalid cookie and missing file.
- `emulators/qemu-a6400/tests/test_qemu_l0176_snapshot_state.py` still passes (2 skips, as
  before).

## 7. Assumptions and limits

- [A] The bootloader's `Backup.bin/.bak` choice follows backup.ko's `Data_check` load rule.
- The `warm` request is a declared stimulus, standing in for im.elf's request. It is not the
  firmware's own power-off path, and the run54 lever path does not reach it.
- Snapshot resume is an emulator shortcut, not settings persistence: it restores the whole
  machine, wizard state included.
- The candidate setup flag (`0x1071977`) is not tested by preloading host-edited bytes. No
  host-made backup image is used anywhere.
- Small run counts: one run per row.

## 8. Next boundary

`UDIF: suspend start: hdmi` → `hdmi_task_suspend` waits on queue `0x00910040` (corrected in
[E0798](0798-ilce-7m3-warm-suspend-hdmi-tx-worker-self-deadlock-and-lwaitstat.md): an HDMI TX
worker self-deadlock; with `hdmi-lwaitstat` the suspend now stops at av-cam's suspend entry). Once the kernel
suspend gets past the UDIF drivers, check that `backup_suspend` writes a count-2 `Backup.bin`,
then that a `BACKUP_PICK_NEWER=1` reboot skips the wizard. Separately, check why im.elf does not
request `warm` after `ActionSendPowerOffOk`.
