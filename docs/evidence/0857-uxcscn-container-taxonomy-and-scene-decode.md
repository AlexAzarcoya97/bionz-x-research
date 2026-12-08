# E0857 — Offline `.uxc` / `.uxd` Container Taxonomy, `libObj.so` Parser Verification, and Scene Record Decode

Date: 2026-12-07. **Strictly offline.** No camera access, no USB, no SD writes, no firmware execution.
Continuation of [E0511](0511-viewsettingmenu-uxc-and-node-architecture.md), [E0513](0513-uxc-container-and-string-resource-resolution.md), [E0657](0657-unicorn-l3-allocator-gles-init-and-sugilite-gpu.md), [E8534](8534-libobj-o1b-widgetlayouter-open.md), and [E8536](8536-libobj-o1b-widgetlayouter-register.md).

## 0. Summary

A binary-grounded offline audit of all **228** `.uxc` files in `ILCE-6400` (`nflasha15_unpacked/share/app/`), cross-checked against `ILCE-7M3` (`extracted_a7m3_404`, **251** files) and `DSC-ZV1` (`extracted_zv1`, **290** files), plus Thumb-2 disassembly of `libObj.so` (`0x0079d4b4..0x0079de00`):

1. **Container Taxonomy Across 228 `ILCE-6400` Files [C]:**
   - **220** `"uxc\x07"` (`0x07637875`) containers (`183` `0x7e` scene/layout files, `34` `0x1e` string tables, `1` `0x3a` color table `color_cmn.uxc`, `1` `0x36` font/language table `lang_cmn.uxc`, `1` `0x26` style table `style_cmn.uxc`).
   - **8** `"uxd\x07"` (`0x07647875`) containers (`0x1a` image/icon atlases: `image_*.uxc`).
   - Cross-body counts: `extracted_a7m3_404` has **251** `.uxc` (`243` `"uxc\x07"` + `8` `"uxd\x07"`; modes `{0: 218, 3: 33}`); `extracted_zv1` has **290** `.uxc` (`283` `"uxc\x07"` + `7` `"uxd\x07"`; modes `{0: 256, 3: 34}`).
2. **`libObj.so` Parser & `'c'` vs `'d'` Magic Branch (`0x0079d4b4..0x0079de00`) [C]:**
   - `0x0079dd38` inspects `ldrb r3, [r0, #2]`: `0x63` (`'c'`) calls `0x0079dc40` (checks `0x07637875` `"uxc\x07"`), `0x64` (`'d'`) calls `0x0079dc9c` (checks `0x07647875` `"uxd\x07"`), and `0x0079ddde` sets body pointer `r6 = r0 + 8`.
   - `0x0079d4b4..0x0079d5c2` decodes the inner header at `r0 = file + 8`:
     - `header_size = u8[0] & 0x7c` (`0x0079d4c6`)
     - `table_mode = u8[0] & 0x03` (`0x0079d4d2`: `0` = 16-bit `<< 2` with `0xffff` sentinel; `1` = 32-bit byte offset; `3` = mixed 16/32-bit using `thresh = u16[r0 + 8]`, `0x8000` extension bit, and `<< 2` scaling)
     - `data_offset = (u32[1] >> 11) & 0x7ffc` (`0x0079d4e6`)
     - `entry_count = u32[1] & 0x1fff` (`0x0079d4f6`)
     - `table_ptr = r0 + header_size`; `data_base = table_ptr + data_offset`.
   - In `ILCE-6400`, `195` files use `r0[0] = 0x08` (`hdr_sz = 8, mode = 0`) and `33` files (`string_*.uxc` except `string_canadianfrench.uxc`) use `r0[0] = 0x0f` (`hdr_sz = 12, mode = 3`).
3. **Record Structure Decode [C]:**
   - **`color_cmn.uxc`** (`312 B`, `mode=0`, `35` slots / `28` valid): 8-byte records `(u32 res_id 0x3a094000|idx, u32 rgba8888)`.
   - **`lang_cmn.uxc`** (`1,048 B`, `mode=0`, `47` slots): `(u32 res_id 0x36066000|idx, NUL-terminated ASCII font name)` (e.g., `FONT_UNIVERS`, `FONT_JAPANESE`, `FONT_KOREAN`, `FONT_S_CHINESE`, `FONT_T_CHINESE`).
   - **`style_cmn.uxc`** (`1,864 B`, `mode=0`, `59` slots): 36-byte fixed records starting with `u32 res_id 0x2607a000|idx`, `0x00000008`, `0`, RGBA8888 foreground color (`0xddddddff`, `0xdd6600ff`, etc.).
   - **`"uxd\x07"` `image_*.uxc` atlases (8 files)**: `mode=0`, each valid entry begins with a 20-byte descriptor `(u32 res_id 0x1a000000|(u16_2<<13)|idx, u32 flags, u16 width, u16 height, u32 uncompressed_size, u32 data_offset)`. For example, `image_cmn_o_direct_169.uxc` entry 0 (`0x1a104000`) encodes `640x480`, `0x00096000` (`614,400 B` = `640*480*2`).
   - **Scene/layout `.uxc` (`viewRootPowerSw.uxc`, `LayoutMaster_Menu.uxc`, `viewmovierecpatch.uxc`)**: Each valid entry begins with a 64-byte (`0x40`) header (`u32 res_id 0x7e000000|(u16_2<<13)|idx` at `+0x00`, `0x00000002` at `+0x0c`, `0x00000009` at `+0x14`, `0x00000038` body offset at `+0x1c`, and entry-tail offsets at `+0x20..+0x28`), followed by a variable-length tag/bytecode payload (`112..432 B` in `viewRootPowerSw.uxc`, `104..716 B` in `LayoutMaster_Menu.uxc`, `344..2,260 B` in `viewmovierecpatch.uxc`).

## 1. Verified Inputs & Hashes

All files under `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/`:

| File | Size (B) | SHA-256 | Magic / Mode | Entries (valid/total) |
| --- | ---: | --- | --- | ---: |
| `lib/libObj.so` | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` | ELF ARM Thumb-2 | — |
| `share/app/viewRootPowerSw.uxc` | 2,192 | `82905912c1791a4d5f4214bf1fbc05ca8350f5190a70510344627025c77f4578` | `uxc\x07` / mode 0 | 8 / 13 |
| `share/app/LayoutMaster_Menu.uxc` | 3,512 | `2979f6a373bd63757ce587fef1e2e7c35406874cd76539d6712b426cb9efe484` | `uxc\x07` / mode 0 | 15 / 15 |
| `share/app/color_cmn.uxc` | 312 | `0bcce3983df45ac38e888f556e4f359c06e51ff8550e5e69b239d7b486dc485b` | `uxc\x07` / mode 0 | 28 / 35 |
| `share/app/lang_cmn.uxc` | 1,048 | `29d40af5c87960629f08addfa2d0f80d0a27490a52672848a5a622f183019337` | `uxc\x07` / mode 0 | 47 / 47 |
| `share/app/style_cmn.uxc` | 1,864 | `23cd955b043de1ac5717ba110f6f8c98e8e69e046b625cbdfe6d9a9ae6069f32` | `uxc\x07` / mode 0 | 59 / 59 |
| `share/app/viewmovierecpatch.uxc` | 44,200 | `49e3f8c94ae13efc2c0787a5a029149de3f188fd103fe61d4e2749009ac516b3` | `uxc\x07` / mode 0 | 34 / 109 |
| `share/app/string_english.uxc` | 375,160 | `b62c58521eca7b0443c5e570aaf8554ae5b05d94f46940dce7d9bc01a94b2921` | `uxc\x07` / mode 3 | 5,742 / 7,778 |
| `share/app/string_canadianfrench.uxc` | 269,932 | `8b7e0d22b7caadc7b628af119532a5ed88d16266867b83769e0aea7b6ddfa3d9` | `uxc\x07` / mode 0 | — |
| `share/app/image_DSC_Entry_Only_169.uxc` | 521,036 | `31b1770b43cec18267ee386aa2eac38a274b9189dba07368a7f836c91a262e3b` | `uxd\x07` / mode 0 | 264 / 264 |
| `share/app/image_DSC_Only_169.uxc` | 12,142,684 | `35897e0409b8deaf9a4ed6a904256840df3da3d078d9e2dcab285a0818e8d98b` | `uxd\x07` / mode 0 | 2,207 / 2,521 |
| `share/app/image_DSLR_Only_169.uxc` | 2,743,984 | `ebe8caa9880294296701fe8f12798122bf80e09f40badd799643130d3016fd21` | `uxd\x07` / mode 0 | 676 / 750 |
| `share/app/image_EVF.uxc` | 2,929,504 | `76e1df60cf627a29926fb4d162643df7227686fba796ab8ceae953f7a32ca4b9` | `uxd\x07` / mode 0 | 1,746 / 2,145 |
| `share/app/image_Fn_Menu_169.uxc` | 148,160 | `3f44e17e3bec9e63a5a5a1bc538fd6e8af06528a818c84be56ffd71932f3d7f0` | `uxd\x07` / mode 0 | 37 / 37 |
| `share/app/image_Rich_Help_Guide_169.uxc` | 4,708,728 | `871772efc0cfcf5e48a8bd9585f1f3090dcc6171b50aa384ff468769952e7e2d` | `uxd\x07` / mode 0 | 168 / 183 |
| `share/app/image_cmn_169.uxc` | 26,227,968 | `1a8f14c7b30ed0878aca2b50047dc5106e8712844c6e2fc3402a7fb50302972c` | `uxd\x07` / mode 0 | 6,550 / 7,016 |
| `share/app/image_cmn_o_direct_169.uxc` | 1,229,312 | `770e377d7ce5721126d992e1fbbcbaa1eda74e032655d570acfc8db81b232fa8` | `uxd\x07` / mode 0 | 2 / 2 |

## 2. Boundary & Grading Discipline

- All 228 `ILCE-6400` `.uxc` containers pass the `libObj.so` outer-header and offset-table parse (`tools/research/uxcscn_indexer.py`).
- Header parsing alone does **not** verify internal payload semantics: the `176` `0x7e` scene files whose internal widget/bytecode payloads were not individually decoded remain `UNMAPPED` in `docs/uxcscn-map/`.
- No original firmware byte was executed in this record, so no `#uxcscn` object is graded `SPEC_READY` here.
