# Mod files -- SD card layout (`PRIVATE/SMOD/`)

Everything specific to `payload.elf` being a mod loader lives here, separate
from the generic SD ELF Loader (`PRIVATE/SBOOT/`, `0_sd_layout.md`).

Like the loader folder, this lives under `PRIVATE/` rather than a hidden
dot-path: the a6000's `FuFsys` SD layer rejects dot-prefixed names, so a
mod loader writing `config/` on-device cannot use `.smod/` (see
`0_sd_layout.md`). (Earlier drafts used `SD/.smod/`.)

```
SD/PRIVATE/SMOD/
  config/            # payload.elf's own persistent configuration storage
  boot_safemode       # "0" | "1" | "-1" -- read and enforced by payload.elf
  mods/              # .mod files
  tools/             # PROPOSAL -- see below
```

## `config/`

`payload.elf`'s own persistent configuration storage. Format and per-mod
layout are its own concern.

## `boot_safemode`

| Value | Meaning |
|---|---|
| `0` / missing / unparseable | Normal -- mods load |
| `1` | Mods disabled for **this boot only**; resets to `0` after |
| `-1` | Mods disabled **until manually cleared** |

Enforced by `payload.elf` itself, not the SD ELF Loader -- intentionally;
the loader always runs `payload.elf` regardless of this value. Same
existence-plus-`1` flag rule as `PRIVATE/SBOOT/boot/`'s flags doesn't apply here
since this is a three-value field, not a plain on/off flag; an unparseable
value defaults to `0`, never to an active value.

## `mods/`

`.mod` files (SMOD v2, see `tools/native_camera/mlv2/mlv2.h`) plus any
mod-owned resource files (`sabin/`, `grain/`, icon assets, etc.).

## `tools/` (proposal)

Launchable, app-like programs (open/close, own UI) vs. a `.mod`'s
persistent toggle. Format, lifecycle, and how `payload.elf` hands one
display/input access are undecided.
