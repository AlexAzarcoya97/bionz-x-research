# E0853 - vcd_firmware.bin C2C AVC header_creator_avc / header_ctrl_avc / venc_ctrl_avc framing path

2026-12-07. Offline MIPS32LE disassembly of the `C2C` H.264 header-emission (`header_creator_avc.cxx`, `header_ctrl_avc.cxx`) and encode-control (`venc_ctrl_avc.cxx`, `venc_hrd_avc.cxx`) functions in `vcd_firmware.bin` (`18b06ba8...`). No camera, USB, service mode, or network access.

## Inputs

| Input | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `vcd_firmware.bin` (`ILCE-6400` 2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin` | 5,445,340 B | `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2` |

Receipt: `artifacts/tests/vcdcodec-c2c-sps-pps-vui-2026-12-07/receipt.json`.

## Method

Located code references (`lui`/`addiu`) to `../../../Spu/control/encode/AVC/header_creator_avc.cxx` (`0x8017e6a8`, 6 refs), `header_ctrl_avc.cxx` (`0x8017e748`, 43 refs), `venc_ctrl_avc.cxx` (`0x8017ec38`, 2 refs), and `venc_hrd_avc.cxx` (`0x8017f110`, 6 refs), walked back to function prologues, and disassembled with Capstone (`CS_ARCH_MIPS`, `CS_MODE_MIPS32 + CS_MODE_LITTLE_ENDIAN`).

## Results

### 1. `header_creator_avc.cxx` Bitstream Writer & NAL Emitters (`0x80070ea8..0x80073a00`)

- **`0x80070ea8`**: initializes the bitstream writer object (`vtable 0x80199364` / `0x80070f48` + `0x80070f60`, buffer ptr `+0x4`, capacity `+0x8`, byte offset `+0xc`, bit-in-byte `+0x10` = `8`, accumulator `+0x14`).
- **`0x80071008`**: writes the 4-byte Annex-B start code (`0x00000001` via `memcpy 0x80119908` from `$gp - 0x7640`, advancing `+0xc` by `4`).
- **`0x80071088`**: reserves/byte-aligns `a1` bytes (`+0xc += a1`).
- **`0x80071114`**: writes `1..4` big-endian bytes (`put_bytes(obj, offset, val, nbytes)`).
- **`0x80071370` / `0x80071438` / `0x800715c0`**: EBSP buffer/byte emitters (`put_bytes_ebsp`, `put_byte_ebsp`) and the **Annex-B `0x03` emulation-prevention inserter** (`0x800715c0`, which tracks consecutive zero bytes at `[s0+0x14]` and inserts `0x03` when `[s0+0x14] == 2` and `(byte & 0xfc) == 0`), used by:
  - **`0x800735bc`**: emits Access Unit Delimiter (AUD) + 4-bit/1-bit/1-bit/2-bit fields.
  - **`0x80073664`**: emits SEI NAL (`NAL type 6` via `0x80071200`), `0xff`-chunked payload type & size (`0x80071438`), EBSP copy (`0x80119908`), and RBSP trailing bits (`0x800714c0`).

### 2. `header_ctrl_avc.cxx` SPS/PPS/AUD Dispatch (`0x80074aec` & `0x800750c8`)

- **`0x80074aec`** dispatches on bitflags `$s6`:
  - **`0x04000000` (`0x80074d7c`)**: sets up a `0x300`-byte scratch buffer at `[s5+0x70]`, calls virtual slot `+0x1c` (`jalr $v0`) to serialize the SPS RBSP, prepends `0x00000001` (`0x80071008`), copies via `0x80119908`, and submits **NAL type `7` (SPS)** to `0x80074250`.
  - **`0x02000000` (`0x80074c44`)**: uses `[s5+0x490]` and submits **NAL type `8` (PPS)** to `0x80074250` (`0x80074d44`).
  - **`0x01000000` (`0x80074ebc`)**: uses `[s5+0x4ac]`/`[s5+0x4b0]`/`[s5+0x4b8]` and submits **NAL type `9` (AUD)** to `0x80074250` (`0x80074fc0`).

### 3. `venc_ctrl_avc.cxx` & `venc_hrd_avc.cxx` Encode Control (`0x8007d7a4`, `0x8007e270`)

- **`0x8007d7a4`** (`venc_ctrl_avc.cxx`) bridges encode setup directly to the E9566 rate-apply function `0x80049ba4`, plus `0x8004a6d0`, `0x800544f8`, `0x8005766c`, `0x8009938c`, `0x80099604`, `0x8010f4d4`, `0x8010f6fc`, and `0x8010faec`.
- **`0x8007e270`** (`venc_ctrl_avc.cxx`) calls `0x800f1590`, `0x800f185c`, `0x800f72f8`.
- **`venc_hrd_avc.cxx`** maps 6 references across `0x8007fd58`, `0x8007ffe0`, `0x80080ee8`, `0x8008147c`, and `0x800815c8` (matching the E9566 HRD/VBV cluster).

## Limits and Next Boundary

- Identifies the SPS/PPS/SEI framing dispatch (`0x80074aec`), Annex-B bitstream helpers (`0x80070ea8..0x80073664`), and `venc_ctrl_avc` rate-control bridge (`0x8007d7a4`).
- The concrete SPS virtual slot `+0x1c` implementation (`pic_width_in_mbs_minus1`, `pic_height_in_map_units_minus1`, `frame_cropping_flag`, VUI aspect ratio) and slice/macroblock encode loop remain open (`F04`).

## Files

- `artifacts/tests/vcdcodec-c2c-sps-pps-vui-2026-12-07/receipt.json`
- `docs/map/sources/vcdcodec.toml` (`E0853`, `VCD20`, `VCD21`, `F04`)
- `docs/vcdcodec-map/shards/C2C_sps_pps_vui_framing.json`
- `docs/map/coverage.toml` (`U-03`: `untouched` -> `partial`)
