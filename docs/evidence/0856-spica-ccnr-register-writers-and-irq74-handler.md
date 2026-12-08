# E0856 - SPICA/CCNR 0xF3850024-0xF38504A4 descriptor table, 0x6374f904 setter census, and IRQ 74 search

2026-12-07. Offline Thumb-2 and data-table audit of `av-cam.bin` (`ILCE-6400` 2.00, `90d515cf...`) covering the `0x6374f904..0x63751294` 3-bank setters, the `0x64529adc..0x6452aae0` register-descriptor table for `E0825` CCNR offsets, and a bounded `IRQ 74` (`0x4A`/`0x2A`) caller search on `0x63d7088a` (`F02`, `F04`). No camera, USB, service mode, or network access.

## Inputs

| Input | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (`ILCE-6400` 2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 B | `90d515cf94085ab05fb3928d983eb664ef639a2b3f743b2478817ffcbef92a5b` |

Receipt: `artifacts/tests/spica-ccnr-irq74-2026-12-07/receipt.json`.

## Results

### 1. `0x6374f904..0x63751294` 3-bank setter census vs `E0825` CCNR offsets

- All setters in `0x6374f904..0x63751294` follow a 40-byte 3-bank pattern (`r1 = 0/1/2` -> `0xf385xxxx`/`0xf395xxxx`/`0xf3a5xxxx`, `str r0, [r3, #imm]`) and load **6** `0xF385xxxx` base literals (`0xf3850000`, `0xf3850100`, `0xf3850400`, `0xf3850500`, `0xf3850600`, `0xf3851c00`), writing **142** distinct `0xF385xxxx` register addresses via `base + #imm`.
- Decoding `base + str_imm` proves **all 9** `E0825` CCNR registers (`+0x24`..`+0x4A4`) **are directly written** by 3-bank `APL` setters in `0x6374f904..0x63751294`, directly bridging `APL` and `CCNR`:
  - `0xf3850024` (`ccnr.out_width`): `0x6374f9cc` (`0x6374f9de`/`0x6374f9e4`, `str r0, [r3, #0x24]` on `0xf3850000`)
  - `0xf3850028` (`ccnr.out_height`): `0x6374f9f4` (`0x6374fa06`/`0x6374fa0c`, `str r0, [r3, #0x28]` on `0xf3850000`)
  - `0xf385002c` (`ccnr.out_pitch`): `0x6374fa1c` (`0x6374fa2e`/`0x6374fa34`, `str r0, [r3, #0x2c]` on `0xf3850000`)
  - `0xf3850418` (`ccnr.sram_in0`): `0x63750180` (`0x63750192`/`0x63750198`, `str r0, [r3, #0x18]` on `0xf3850400`)
  - `0xf3850420` (`ccnr.frame0`): `0x637501d0` (`0x637501e2`/`0x637501e8`, `str r0, [r3, #0x20]` on `0xf3850400`)
  - `0xf3850428` (`ccnr.sram_in1`): `0x63750220` (`0x63750232`/`0x63750238`, `str r0, [r3, #0x28]` on `0xf3850400`)
  - `0xf385042c` (`ccnr.frame1`): `0x63750248` (`0x6375025a`/`0x63750260`, `str r0, [r3, #0x2c]` on `0xf3850400`)
  - `0xf3850450` (`ccnr.aux`): `0x63750360` (`0x63750372`/`0x63750378`, `str r0, [r3, #0x50]` on `0xf3850400`)
  - `0xf38504a4` (`ccnr.luma_plane`): `0x63750578` (`0x6375058a`/`0x63750592`, `str r0, [r3, #0xa4]` on `0xf3850400`)

### 2. `0x64529adc..0x6452aae0` CCNR unit-0/unit-1 descriptor table

- Searching the entire `av-cam.bin` image finds **exactly one** literal occurrence for each of the 9 `E0825` CCNR addresses, all inside a contiguous 12-byte-stride `(id, unit0_addr, unit1_addr)` descriptor table:
  - `0x64529adc`: `(0x40539, 0xf3850024, 0xf3950024)` (`ccnr.out_width`)
  - `0x64529ae8`: `(0x4053a, 0xf3850028, 0xf3950028)` (`ccnr.out_height`)
  - `0x64529af4`: `(0x4053b, 0xf385002c, 0xf395002c)` (`ccnr.out_pitch`)
  - `0x6452a7bc`: `(0x4059c, 0xf3850420, 0xf3950420)` (`ccnr.frame0`)
  - `0x6452a7d4`: `(0x4059f, 0xf385042c, 0xf395042c)` (`ccnr.frame1`)
  - `0x6452a840`: `(0x4059a, 0xf3850418, 0xf3950418)` (`ccnr.sram_in0`)
  - `0x6452a858`: `(0x4059e, 0xf3850428, 0xf3950428)` (`ccnr.sram_in1`)
  - `0x6452aa8c`: `(0x405a6, 0xf3850450, 0xf3950450)` (`ccnr.aux`)
  - `0x6452aae0`: `(0x405b3, 0xf38504a4, 0xf39504a4)` (`ccnr.luma_plane`)

### 3. Bounded `IRQ 74` (`0x4A`/`0x2A`) caller search (`F02`)

- Scanning all `bl #0x63d7088a` (the `SPC02` OSAL IRQ registration helper at `0x63a1baf6`) across `0x635C6000..0x63D66000` yields **0** callers with an immediate `#0x4a` (74) or `#0x2a` (42) in the preceding 12 bytes, showing `IRQ 74` (`cxd90045-ccnr-0`) is registered via a parameterized/table driver rather than an immediate call to `0x63d7088a`.

## Limits and Next Boundary

- Static table and immediate-caller search only; identifying the consumer of the `0x64529adc` descriptor table, the `IRQ 74` ISR via runtime/Ghidra IRQ-table inspection (`F02`), and CCNR sharpening/chroma registers (`F04`) remain open.

## Files

- `artifacts/tests/spica-ccnr-irq74-2026-12-07/receipt.json`
- `docs/map/sources/spica.toml` (`E0856`, `SPC20`, `SPC21`, `F02`, `F04`)
- `docs/spica-map/shards/P1B_ccnr_block.json` (`9 ccnr.* anchors + apl.subfn_range` -> `DECOMPILED`)
- `docs/map/coverage.toml` (`U-06`)
