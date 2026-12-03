# SD ELF Loader spec

See `0_sd_layout.md` for file layout. This covers the loader's behavior. It
knows nothing about mods -- it verifies and runs an ELF (`payload.elf`); what
that ELF happens to do (load `.mod` files) is its own business, covered in
`2_sd_layout_mods.md`.

## Role

The permanent cold-boot stage (Mod Manager -> SD ELF Loader -> `payload.elf`
-> `.mod`). Installed as a lasting NAND change, so it does as little as
possible:

- decide whether to run `payload.elf` at all;
- enforce the escape hatches and `boot_last` bookkeeping;
- verify `payload.elf` (ELF sanity + device/fw tag + hash) before running
  it, falling back to `.bak`;
- nothing else -- menus, mod scanning, config, `boot_safemode` are
  `payload.elf`'s job.

Same shape as the working ILCE-6400 `mlv2` SD-boot system
(`tools/native_camera/mlv2/sd_boot_hook.c`, `sd_boot.sh`, `mlv2_guard.c`).

## Hook and core

- **Hook** -- device-specific, NAND-resident, at whatever location is
  natural for that device: gets control at boot (`/etc/ld.so.preload` on
  a6400, an `LD_PRELOAD` line in `/setting/env.txt` on a6000), then
  runs `sd_elf_loader_core.sh`, passing it the device
  identity and the `sd_boot_disable` path. No other logic of its own.
  Naming/implementation is entirely the device's own call.
- **Core** (`sd_elf_loader_core.sh`) -- a shell script (unless a compiled
  binary turns out to be worth it), meant to be shared, unmodified, across
  devices -- unproven until a second device is ported. Also NAND-resident
  (the SD card only ever holds its *data*, `SD/PRIVATE/SBOOT/`, never its code),
  but at a **fixed location, the same on every device** (on `$PATH`, or a
  fixed absolute path where that can't be guaranteed) -- unlike the hook,
  it must not move per device, since `payload.elf` needs to find it to use
  `mark` (below) without per-device config. Installed by Mod Manager, same
  as the hook and device identity.

## Device identity

Burned into the hook (or a file next to it) by **Mod Manager** at install
time, passed to the core, checked against `payload.elf`'s own ELF-note tag.
No live cross-check against the camera's own firmware record -- trust is
Mod Manager's install plus the payload header matching, nothing more.
Someone who wants to bypass this (e.g. via `boot_unverified_elf`) can;
there's no protection against a deliberate actor, by design.

## Escape hatches

| Flag | Where | Set/cleared by |
|---|---|---|
| `sd_boot_disable` | camera NAND, next to the hook | out-of-band device access only |
| `boot_disable` | `SD/PRIVATE/SBOOT/boot/boot_disable` | any card reader |

Both checked by the core, first, before anything else (including before the
SD card's other contents are read for `boot_disable`'s own check). Either
one set: do nothing, camera boots stock. Neither is ever set automatically
by the core -- only deliberate human action. A missing or unreadable SD card
is handled the same way (nothing to load, not logged as a failure).

**The loader never locks itself out on its own.** Exhausting recovery (no
`.bak`, or `.bak` also fails) just boots stock *for that boot* and retries
fresh next boot -- stock boot is always safe, so nothing is lost by
retrying forever. Only a verifiably new `payload.elf` (automatic, via the
hash check below) or a human setting one of the two flags above
(deliberate) changes that.

## `boot_unverified_elf`

Checked right after the escape hatches, before anything else. If set: skip
all `payload.elf` verification and all `boot_last` bookkeeping, `execve()`
the file directly if it exists (else boot stock). No cross-check beyond
ordering -- intended, since this is an emulator-only bypass with no real
device at risk.

## Promoting `.bak`

At the start of every boot, before the hash check: if `payload.elf` is
missing and `payload.bak.elf` exists, copy it in. No separate flag needed --
an empty primary slot with a backup present is the trigger. The hash check
right after then sees a mismatch and gives the promoted file a clean
`boot_last` slate automatically.

## `payload.elf` hash check

Hash `payload.elf`, compare to `boot_last_payload_hash`. Mismatch -> reset
`boot_last` to a clean state, store the new hash. A different payload
always gets a fresh set of attempts.

## `boot_last` state machine

| State | Written by |
|---|---|
| `ok` | `payload.elf` -- resets the count, stored bare |
| `payload_verify` | core |
| `payload_exec` | core |
| `err_invalid_payload` | core |
| `payload_start` | `payload.elf` |
| `payload_verify_mods` | `payload.elf` |
| `payload_load_mods` | `payload.elf` |

Every state but `ok` is `"<count> <state>"`; count = consecutive non-`ok`
boots, updated once per boot. The same states are written whether
`payload.elf` or `payload.bak.elf` is running -- which file it actually was
is recorded in `boot_log` only, not here.

**Per boot:** inherited `err_invalid_payload` -> write it again, boot stock
(nothing's changed since last time). Count `> 2` -> skip straight to
`.bak`. Otherwise verify `payload.elf`: pass -> exec; fail -> fall back to
`.bak` immediately, regardless of count.

**`.bak` fallback:** rename `payload.elf` -> `payload.bad.N.elf` (next
unused index; oldest pruned once 3 exist), verify `payload.bak.elf`; pass
-> exec; fail (or no `.bak`) -> write `err_invalid_payload`, boot stock.
Never touches the escape hatches.

`payload.bak.elf` is refreshed by the auto-updater, not by the core.

## Marking state

`payload.elf` writes its own states and ad-hoc log lines through the same
`sd_elf_loader_core.sh` the hook invokes, found at its fixed, device-wide
location (see "Hook and core" above) -- no separate utility:

- `sd_elf_loader_core.sh mark state <key> [<message>]` writes one of the
  fixed `boot_last` states and also appends a line to `boot_log`.
- `sd_elf_loader_core.sh mark log <key> <message>` writes only to
  `boot_log`, never touching `boot_last`.

`payload.elf` is free to do its own, separate, more performant logging
beyond that.

## Verification

In order, stop at first failure:

1. **ELF sanity** -- `\x7fELF`, `ELFCLASS32`, `ELFDATA2LSB`, `EM_ARM`,
   `ET_EXEC`/`ET_DYN`. The core hands off via plain `execve()`, no custom
   loader, so a malformed file must fail here, not crash the kernel's
   loader.
2. **Device/firmware tag** -- an ELF note, checked against the identity
   the hook passed in.
3. **Integrity hash** -- `fnv1a_32` over the payload contents.

## Full per-boot sequence (`sd_elf_loader_core.sh`, invoked by the hook)

```
 1. sd_boot_disable or boot_disable set?       -> stop, boot stock.
 2. SD card present and readable?              -> no: stop, boot stock.
 3. boot_unverified_elf set?
      yes -> payload.elf exists? execve it. else stop, boot stock.
 4. payload.elf missing, payload.bak.elf present? -> copy bak -> elf.
 5. payload.elf (and .bak) both absent?         -> stop, boot stock.
 6. Hash payload.elf vs boot_last_payload_hash; mismatch -> reset boot_last, store hash.
 7. Read boot_last; count = 0 (missing/"ok") or previous+1.
 8. inherited == err_invalid_payload -> write it again, stop, boot stock.
    count > 2                       -> go to 10.
 9. write payload_verify; verify payload.elf.
      pass -> write payload_exec; execve. Done.
      fail -> go to 10.
10. payload.bak.elf exists?
      no  -> write err_invalid_payload, stop, boot stock.
      yes -> rename elf -> payload.bad.N.elf (prune oldest past 3);
             write payload_verify; verify bak.
               pass -> write payload_exec; execve(bak). Done.
               fail -> write err_invalid_payload, stop, boot stock.
```

## Division of responsibility

| SD ELF Loader | `payload.elf` |
|---|---|
| Hook (entry point) | Menu-hook installation |
| Escape hatches, `boot_last`/hash bookkeeping, `boot_unverified_elf` | `boot_safemode` enforcement |
| `payload.elf`/`.bak` verification and fallback | Mod scanning, lifecycle, `config/` |
| `mark` subcommand shared with `payload.elf` | Calls `mark` for its own states; own separate logging beyond that |

## Entry point (device-specific)

- **a6400**: `mlv2_sd_boot_hook.so` via `/etc/ld.so.preload`, self-filters
  on `/proc/self/exe` + `getuid()==0`. Proven on hardware.
- **a6000**: an `LD_PRELOAD` line in `/setting/env.txt` pointing at a
  NAND-resident preload `.so`. The stock initrd `/sbin/init` reads `env.txt`
  (`set_oreore_env`) and `putenv`s each line into its environment *before*
  spawning the camera stack, so the `.so` is inherited by every dynamically
  linked process (`bootin.elf`, `sen.elf`, `s_start_android.sh`, `im.elf`).
  The `.so` self-filters on `/proc/self/exe == /usr/bin/im.elf` and fires once,
  from the camera UI process -- chosen because by then the SD card is mounted
  (FuFsys at `/android/mnt/sdcard`), so `payload.elf` can be read from, and
  `boot_last`/`boot_log` written to, the card with full rw. Two gotchas the
  hook/loader must handle: `im.elf` starts *before* the SD finishes mounting,
  so the loader poll-waits for `payload.elf` (observed ~50s); and FuFsys files
  may not be executable, so the loader stages the payload to a vfat scratch
  path (`/tmp`) before `execve()`.
  - `env.txt` is only read when `/setting/mode/dmode` **exists**; set it to `3`
    (default full-boot). Not `0` (takes a fast path that skips the camera-stack
    spawn) and not `e`/`d`/`k`/`g` (each sets a competing `/usr/tool/lib*`
    debug `LD_PRELOAD` that would overwrite ours).
  - Both `/setting/env.txt` and `/setting/mode/dmode` are on the writable
    `nflasha2` settings partition, so they persist across cold boot.
  - This **supersedes** the earlier `/usr/bin/s_start_android.sh` patch idea:
    `/usr` is a read-only LZPT partition (`dnflasha15`) with no runtime write
    path, so a `/usr` file cannot be changed on-device without an offline
    repack. Proven on the emulator (cold boot -> im.elf hook -> `payload.elf`
    loaded and run from the SD).

Future devices should re-evaluate rather than assume either transfers.
