# SD ELF Loader -- SD card layout (`PRIVATE/SBOOT/`)

This folder is the SD ELF Loader's *data*, not its code -- the loader
itself (hook + `sd_elf_loader_core.sh`) lives entirely on the camera's NAND;
see `1_sd_elf_loader.md`. No mod-specific concepts live here either; mod
files (`.smod/`) are in `2_sd_layout_mods.md`.

The folder lives under `PRIVATE/` (Sony-reserved, writable, and not shown in
the camera's photo/playback views), not at a hidden dot-path. On the a6000 the
camera exposes the card through a custom FUSE layer (`FuFsys` at
`/android/mnt/sdcard`) that **rejects dot-prefixed names** (`.sboot` -> ENOENT),
so a loader running on-device cannot create or write `.sboot/`; `PRIVATE/SBOOT/`
works there and on any Sony card format. (Earlier drafts used `SD/.sboot/`.)

```
SD/PRIVATE/SBOOT/
  boot/
    boot_disable                 # SD-side escape hatch (existence + "1")
    boot_unverified_elf           # emulator-only bypass; not created by default
    boot_last                    # "<count> <state>" or "ok"
    boot_last_payload_hash        # hash boot_last's count is valid against
    boot_log                     # full verbose boot log
    payload.bak.elf               # last known-good payload (updater-managed)
    payload.bad.0.elf             # last 3 failed payloads, oldest pruned
    payload.bad.1.elf
    payload.bad.2.elf
  payload.elf                  # the ELF being loaded; real, executable ELF
```

Every `.elf` lives in `boot/` except `payload.elf` itself.

## `boot/`

All boot-tracking files, one folder.

**Flag rule:** every on/off flag here (`boot_disable`, `boot_unverified_elf`)
requires existence *and* content `1` to count as set -- an empty/garbage
file is never read as active.

### `boot_disable`

SD-side twin of the loader's on-NAND `sd_boot_disable` (`1_sd_elf_loader.md`):
same effect (boot stock, nothing runs), editable from any card reader
instead of needing device access. Overrides even a freshly-updated
`payload.elf`'s clean slate.

### `boot_unverified_elf`

Not created by default -- documented only, added by hand. Skips all
`payload.elf` verification and all `boot_last` bookkeeping; just
`execve()`s it. Mainly for emulator use; no protection on a real device.

### `boot_last`

Boot-health state; see `1_sd_elf_loader.md`.

### `boot_last_payload_hash`

Hash of the `payload.elf` `boot_last`'s count applies to; a mismatch resets
the count.

### `boot_log`

Full verbose log, for humans. Which file (`payload.elf` vs `.bak`) actually
ran is recorded here, not in `boot_last`.

### `payload.bak.elf` / `payload.bad.N.elf`

`payload.bak.elf`: last known-good payload, used for rollback; refreshing it
is the auto-updater's job, not the loader's. `payload.bad.N.elf`: payloads
moved aside after failing, newest 3 kept (oldest pruned past that).

## `payload.elf`

The ELF the loader verifies and runs. Must be a real, executable ELF -- the
loader hands off via plain `execve()`, no custom loader of its own. Device/
firmware tag lives in an ELF note. What `payload.elf` actually does (load
`.mod` files) is outside this document -- see `2_sd_layout_mods.md`.
