# E0849 - idt_cam.bin 0x80-byte header and 68-slot section directory across ILCE-6400, ILCE-7M3, and ZV-1

2026-12-07. Offline structural decode of `idt_cam.bin` (`D1A`) across three canonical firmware trees (`ILCE-6400` 2.00, `ILCE-7M3` 4.04, `ZV-1` 2.01) and negative search of `av-cam.bin` (`ILCE-6400` 2.00). No camera, USB, service mode, or network access.

## Inputs

| Body | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `ILCE-6400` 2.00 | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/sabin/idt_cam.bin` | 176,528 B | `d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92` |
| `ILCE-7M3` 4.04 | `firmware/extracted_a7m3_404/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/sabin/idt_cam.bin` | 176,528 B | `d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92` |
| `ZV-1` 2.01 | `firmware/extracted_zv1/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/sabin/idt_cam.bin` | 176,528 B | `45ffdff1354dd236111572df69b63e902c3d4603e0a04016706de6b163794778` |
| `av-cam.bin` (`ILCE-6400` 2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 B | `90d515cf94085ab05fb3928d983eb664ef639a2b3f743b2478817ffcbef92a5b` |

Receipt: `artifacts/tests/idtdmm-d1a-header-directory-2026-12-07/receipt.json`.

## Results

### 1. Header (`0x00..0x7F`, 32 little-endian 32-bit words)

All three bodies share the exact same 32-word `0x80`-byte header:

- `+0x00`: `0xB03B003D` (low halfword `0x003D` TOP rule)
- `+0x04`: `0x001F3442`
- `+0x08`: `0x20000004` (`slot 0` tag `(0x20 << 24) | (slot << 8) | 0x04`)
- `+0x0C`: `0x00000910` (2,320 B; pre-slot-1 region `0x80..0x980` is `0x900` = 2,304 B)
- `+0x10`: `0x00000280`, `+0x14`: `0x00000910`
- `+0x18`: `0x0002B190` (176,528 B total file size)
- `+0x1C`: `0x0002B080` (176,256 B directory offset; tail `0x110` = 272 B = 68 `u32` slots)
- `+0x20..+0x78`: `0x00000218`, `0x00000060`, `0x00007800`, `0x00000682`, `0x00000278`, `0x00000277`, `0x00000278`, `0x00000277`, `0x00002000`, `0x00004000`, `0x00006000`, `0x00008800`, `0x00000000`, `0x00048000`, `0x00048200`, `0x00048100`, `0x00048160`, `0x00049D00`, `0x3FF80000`, `0x0004825C`, `0x0000001F`, `0x000481C0`, `0x00048C08`
- `+0x7C`: `0xAFCD900F`

### 2. 68-Slot Section Directory (`0x2B080..0x2B18F`)

- The directory holds `68` `u32` offsets (`slots 0..67`), of which `37` are non-zero (`0x980` at slot 1 through `0x29E00` at slot 66; slot 0 and slot 67 are `0`).
- Every non-zero slot offset is `0x80`-aligned, strictly increasing in slot index order, and partitions `[0x980, 0x2B080)` contiguously with no gaps.
- Each section begins with its own sub-header carrying `0x003D` in `word[0]` low 16 bits (`0xB033003D` or `0xB01F003D`) and `0x20000004 | (slot << 8)` in `word[2]` (verified for slots `1..66`, e.g. slot 1 `0x20000104`, slot 66 `0x20004204`).

### 3. Cross-Body Comparison & `av-cam.bin` Search Negative

- `ILCE-6400` 2.00 and `ILCE-7M3` 4.04 `idt_cam.bin` are byte-for-byte identical (`d21e2c0b...`).
- `ZV-1` 2.01 (`45ffdff1...`) has an identical `0x80`-byte header, identical `0x900`-byte pre-slot-1 block (`0x80..0x980`), identical 68-slot directory, and byte-identical payloads in 36 of 37 non-zero sections; **only Slot 15 (`0x10F00..0x11B80`, 3,200 B) differs** between `ILCE-6400`/`ILCE-7M3` and `ZV-1`.
- Static byte/string search of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) finds zero literal occurrences of `0xB03B003D`, `0x20152000`, `idt_cam`, or `IDT_CAM`, indicating `av-cam.bin` does not embed or name the `idt_cam.bin` container directly.

## Limits and Next Boundary

- Structural offsets, section boundaries, and cross-body diffs are established; semantic meanings of the `+0x20..+0x7C` header words and each of the 37 non-zero slots (including Slot 15's body-specific delta) require tracing the IDT/CP consumer (`D1B`/`D1C`).

## Files

- `artifacts/tests/idtdmm-d1a-header-directory-2026-12-07/receipt.json`
- `docs/map/sources/dmm-idt.toml` (`E0849`, `DMM22`)
- `docs/idtdmm-map/shards/D1A_idt_header_directory.json`
