# E0851 - SPICA P1A (0x63a1b210, base table 0x63e2374c) and all 9 P1B APL/CCNR consumer functions

2026-12-07. Offline Thumb-2 disassembly of `av-cam.bin` (`ILCE-6400` 2.00, ORIL base `0x635C6000`) covering `P1A` (`0x63a1b210` block, `0x63e2374c` `aif_drv` base table) and all 9 `P1B` entry points (`0x6374f870`, `0x63751296`..`0x6375160a`). No camera, USB, service mode, or network access.

## Inputs

| Input | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (`ILCE-6400` 2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 B | `90d515cf94085ab05fb3928d983eb664ef639a2b3f743b2478817ffcbef92a5b` |

Receipt: `artifacts/tests/spica-p1a-p1b-decode-2026-12-07/receipt.json`.

## Results

### 1. `P1A` `0x63a1b210` block & `spica.base_table` (`0x63e2374c`)

- **`0x63a1b210`** is a guarded one-time registration stub (`cbnz r3, #0x63a1b22a; bl #0x63633a90; movs r3, #1; str r3, [r4]`). Immediately following at `0x63a1b284` is the per-unit `SpicaHwAccess` channel/MMIO descriptor initializer (`r1 == 0`: channels `0x35/0x33/0x34` and `0xf3811280/0xf3811200/0xf3811300`; `r1 == 1`: channels `0x38/0x36/0x37` and `0xf3911280/0xf3911200/0xf3911300`), followed by `0x63a1b2d2` (command submit via `0x639b1198`/`0x63a1c3d8`).
- **`0x63e2374c` (`spica.base_table`)** stores 12-byte (3-word) `aif_drv` channel entries: `(0xf3002000, 0xf3002200, 0x0)`, `(0xf3002000, 0xf3002280, 0x100)`, `(0xf3002000, 0xf3002300, 0x200)`, `(0xf3002000, 0xf3002380, 0x301)`, `(0xf3002000, 0xf3002400, 0x401)` — `0xf3002000` paired with `0x80`-spaced per-channel control blocks.

### 2. `P1B` 9 `0xF385/0xF395/0xF3A5` entry points (`APL` 3-bank programmers)

All 9 `P1B` functions program the 3 `APL` banks (`bank 0 = 0xF385xxxx`, `bank 1 = 0xF395xxxx`, `bank 2 = 0xF3A5xxxx` selected by `r1`) rather than `CCNR` sharpening/NR geometry registers (`+0x24..+0x4A4`):

- **`0x6374f870`**: `0x24`-byte entry table lookup/callback dispatcher (`0x6374c9d8` -> `0x635dd6a4`), zero direct `0xF385/0xF395/0xF3A5` literals.
- **`0x63751296`**: 3-bank wrapper (`0xf385/0xf395/0xf3a5` pages `+0x1100`, `+0x1200`, `+0x1300`, `+0x1400`) calling `0x63cb94ce`, `0x63cb95b4`, `0x63cb9776`, `0x63cb9938`.
- **`0x6375144a`, `0x63751492`, `0x637514de`** (actual Thumb entries `0x63751448`, `0x63751490`, `0x637514dc`): 3-bank `bfi` byte-pair writers writing 10 byte pairs (`20` bytes) into `+0x00`, `+0x0C`, `+0x18` word offsets of `+0x0200` (fallback `0xf3850200`).
- **`0x6375152a`, `0x63751572`, `0x637515be`** (actual Thumb entries `0x63751528`, `0x63751570`, `0x637515bc`): 3-bank `bfi` byte-pair writers writing 10 byte pairs into `+0x00`, `+0x0C`, `+0x18` word offsets of `+0x1000` (fallback `0xf3851000`).
- **`0x6375160a`**: 3-bank 5-block LUT `memcpy` (`0x63ab8098`) copying `0x3E0` bytes from `[r0+0..0x3DF]` to bank offsets `+0x1800` (`0xF0` B), `+0x1900` (`0xD4` B), `+0x1A00` (`0xF4` B), `+0x1B00` (`0xE4` B), and `+0x1F00` (`0x44` B).

## Limits and Next Boundary

- Decodes the `P1A` init/channel descriptor + `0x63e2374c` table and all 9 `P1B` `APL` bank programmers.
- Does **not** decode `CCNR` sharpening/chroma/reference frame registers (`+0x24..+0x4A4`) or `IRQ 74` (`F02`, `F04`).

## Files

- `artifacts/tests/spica-p1a-p1b-decode-2026-12-07/receipt.json`
- `docs/map/sources/spica.toml` (`E0851`, `SPC18`, `SPC19`)
- `docs/spica-map/shards/P1A_spica_core.json`
- `docs/spica-map/shards/P1B_ccnr_block.json`
- `docs/map/coverage.toml` (`U-06`)
