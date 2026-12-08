# E0873: `vcd_firmware.bin` Boot/ISR, Mailbox/Dispatch, SPS/VUI Open-Gate Framing, and ZIMA SABIN (`0x91130AAA`) Decode

## 1. Identity & Scope

- **Date:** 2026-12-07
- **Primary input:** `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin` (5,445,340 B, SHA-256 `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2`, base `0x80000000`, MIPS32LE, `SW_VER_12_21_31_0`).
- **Secondary inputs:**
  - `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`ORIL`, base `0x635c6000`, ARM/Thumb-2).
  - All 58 magic-bearing `0x91130AAA` files under `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/sabin/`.
- **Receipt:** `artifacts/tests/tier1-vcdcodec-e0873/receipt.json` (SHA-256 `03b7078c36e22e90518e48994cb0ae6005c36390f9c86b92f5c94ea02f0a24bd`).
- **Method:** Static MIPS32LE and ARM/Thumb-2 disassembly via Capstone `5.0.7` and binary structure analysis; no emulator execution or camera hardware access.

## 2. `C2C` Closure (`Q-C2C-2`): SPS (`0x80071c38`), VUI (`0x800718f0`), and 3:2 Open-Gate Signalling

1. **SPS writer `0x80071c38(ctx, param_buf, ...)` (`vtable 0x8019933c` slot `+0x1c`, `$s5 = $a1 + 8`):**
   - `0x80071d94`: `pic_width_in_mbs_minus1` = `($s5 + 8)[9:0]` via `ue(v)` (`0x800714f4`).
   - `0x80071da4`: `pic_height_in_map_units_minus1` = `($s5 + 8)[17:10]` via `ue(v)`.
   - `0x80071db4`: `frame_mbs_only_flag` = `($s5 + 8)[18]` via `put_bits` (`0x80071230`).
   - `0x80071dec`: `frame_cropping_flag` = `($s5 + 8)[21]` (`0x00200000`). When set (`0x80071e8c..0x80071ec4`):
     - `frame_crop_left_offset` = `($s5 + 8)[31:22]`
     - `frame_crop_right_offset` = `($s5 + 0xc)[9:0]`
     - `frame_crop_top_offset` = `($s5 + 0xc)[19:10]`
     - `frame_crop_bottom_offset` = `($s5 + 0xc)[29:20]`
   - `0x80071e14`: `vui_parameters_present_flag` = `($s5 + 0xc)[30]` (`0x40000000`). When set (`0x80071e74`), calls VUI writer `0x800718f0($a0, $a1 + 0x66c, $a1 + 0x974)`.
2. **VUI writer `0x800718f0(ctx, vui_struct, ...)` (`$s1 = $a1 + 0x66c`):**
   - `0x80071920`: `aspect_ratio_info_present_flag` = `vui[0][0]` (`u(1)`).
   - `0x80071bf0`: if set, `aspect_ratio_idc` = `vui[0][8:1]` (`u(8)`).
   - `0x80071c00..0x80071c2c`: if `aspect_ratio_idc == 0xff` (`Extended_SAR`), emits `sar_width` = `*(u16*)(vui + 4)` (`u(16)`) and `sar_height` = `*(u16*)(vui + 6)` (`u(16)`).
3. **Parameter-struct populators (`0x80099ac4`, `0x8009c28c`, `0x8009a77c`):**
   - **Primary open-parameter path `0x80099ac4`** (`$s0 = KSEG0(*(msg+4)) + 0x84`):
     - Calls `0x8009c28c(ctx, $s0[0x11], $s0[0x12])` to write `pic_width_in_mbs_minus1 = $s0[0x11]` and `pic_height_in_map_units_minus1 = $s0[0x12]` (or `($s0[0x12]+1)/2 - 1` when `*(ctx+0x363c) == 1`).
     - Reads `u8 $s0[0x34]` -> `frame_crop_right_offset` (`$s1+0xc[9:0]`) and `u8 $s0[0x35]` -> `frame_crop_bottom_offset` (`$s1+0xc[29:20]`), setting `frame_cropping_flag = (($s0[0x34] | $s0[0x35]) != 0)` (`$s1+8[21]`). Left/top crop offsets are not populated in this path (remain 0).
     - Reads `u8 $s0[0x31]` -> `aspect_ratio_idc` (`vui[0][8:1]`) and `aspect_ratio_info_present_flag = ($s0[0x31] != 0)` (`vui[0][0]`), `u8 $s0[0x32]` -> `sar_width` (`vui+4`), `u8 $s0[0x33]` -> `sar_height` (`vui+6`).
   - **Secondary VUI-update path `0x8009a77c`** (`$t0 = $a1 + 0x1c`): when `(*($a1+8) & 0x4000) != 0`, sets `aspect_ratio_info_present_flag = (*($a1+8) >> 9) & 1`, and if set writes `aspect_ratio_idc = $a1[0x1c]`, `sar_width = $a1[0x1d]`, `sar_height = $a1[0x1e]`.
4. **Answer to `Q-C2C-2`:** `vcd_firmware.bin` does not hardcode 16:9 aspect or clamp 3:2 Open-Gate dimensions in SPS/VUI. Both `frame_cropping_flag` (`frame_crop_right_offset`, `frame_crop_bottom_offset` as `u8` 0..255) and VUI `aspect_ratio_idc`/`sar_width`/`sar_height` are driven directly by host parameters (`+0x31..+0x35` in `0x80099ac4`):
   - `1996x1332` (125x84 MBs = `2000x1344`): `pic_width_in_mbs_minus1 = 124`, `pic_height_in_map_units_minus1 = 83`, 4:2:0 `crop_right = 2`, `crop_bottom = 6` (4:2:2 `crop_bottom = 3`).
   - `3240x2160` (203x135 MBs = `3248x2160`): `crop_right = 4`, `crop_bottom = 0`.
   - `3840x2160` (240x135 MBs): `crop_right = 0`, `crop_bottom = 0`.
   - 3:2 DAR vs 16:9 DAR can be signalled either as square pixels (`aspect_ratio_idc = 1`) on `1996x1332` / `3240x2160` or via `Extended_SAR` (`aspect_ratio_idc = 255`, `sar_width`/`sar_height` in `u8` `+0x32/+0x33`).

## 3. `C1A` Boot & Runtime (`Q-C1A-1`)

- **`0x80000000`:** `b 0x80000040`, skipping the 48-byte version header `SW_VER_12_21_31_0` (`0x80000010..0x8000003f`).
- **`0x80000040`:** reads `CP0_Status ($12,0)`, tests bit 20 (`SR`), branches to `0x80000400` (a second copy of the reset stub exists at `0x80002400`).
- **`0x80000400`:** sets `CP0_Config ($16,0) = 3` (K0 cacheable write-back), `CP0_Cause ($13,0) = 0`, `CP0_Status ($12,0) = 0x10400000` (`CU0=1, BEV=1`), `$gp = 0x9fc088c8`, `$sp = 0xbfc00cc8`, checks PC bit 29 (`0xbfc0xxxx` ROM copy), zeroes initial BSS (`0x800005d0`), clears `BEV` (`0x80000590..0x800005a0`), and `jalr 0x80004300`.
- **`0x80004300` (`crt0`):** sets `CP0 $25,0 = 0x80004000`, `$gp = 0x802f2920`, `$sp = 0x804c7008`, zeroes main BSS `0x802fc8b4..0x80304e78` (`0x8000433c`), initializes heap at `0x80325ff0` size `0x1a0000` (`0x80004368`, ptr stored at `0x802fc92c`), and jumps to RTOS init `0x800f2348` (22 static tasks at `0x8019da98`, 129 semaphores/events at `0x8019dd00`, 6 mutex/queue slots at `0x802ed994`).

## 4. `C1B` Exception & Interrupt Dispatch (`Q-C1B-1`)

- **`0x80004480`** installs the 4-instruction trampoline `0x800044b0..0x800044c0` (`lui $k0, 0x8000; addiu $k0, 0x4aec; jr $k0; nop`) at `0x80000000`.
- **`0x80004aec` (unified exception/ISR dispatcher):** checks `CP0_Status` IE (`& 1`) or `CP0_Cause` ExcCode (`& 0x7c`); if neither, `eret`. Saves register context (`0x80004964`), increments nesting counter `0x802ec910`, clears IE/EXL/ERL, and checks `ExcCode`:
  - On `ExcCode == 0` with `IP7` (`0x8000`, CP0 timer): reloads `CP0_Compare = 0x0032a8c0` (`3,320,000` ticks) and calls RTOS tick `0x800f046c`.
  - Otherwise indexes `0x8019e618` (stride 8, `+4` = handler) by `(Cause & 0x7c) << 1`. Entry 0 (`ExcCode=0`) is **`0x8000400c`**, which scans the 8-entry `IP0..IP7` table `0x8019e570` (stride 8): `IP[4]` (`0x00001000` -> `0x800040c8`) calls hardware IRQ controller `0x80007e5c(4)`; `IP[5]` (`0x00002000` -> `0x800040e4`) logs/asserts.

## 5. `C1C` Mailbox Framing (`Q-C1C-1`) & KSEG0 Command Dispatch (`Q-C1C-3`)

- **Mailbox framing (`0x800dc78c`, `0x800dc8d8`, `0x800db7b0`):**
  - `CmdPacketAlign = 0x40` (64-byte aligned packets; D-cache `cache 0x19` line flush/invalidation at `0x800db7c0`, `0x800e3abc`).
  - `mailbox_grp_num = 4` (`0x8019da48`, stride `0x18`). `0x800dc78c` writes the 32-bit doorbell/response word `0x80000000 | (sub_id << 16) | code` to `*(table[grp] + 8)` and logs hardware timer `0xbe0000ac` into trace ring `0x80666aa0..0x80666c20` (stride `0xc`).
  - Packet header: `+0x00` `MailboxGpID` (`u8 < 4`), `+0x01` `CmdNum` (`u8 < 0x4b`), `+0x02` `Core/Dir` (`u8`), `+0x14` MBUS payload pointer (`MemHandle::mbus_to_va` via `0x80660000` base/delta).
- **KSEG0 Command-ID Dispatch Tables:**
  - **Primary 75-entry table `0x8019d490`** (stride `4`, dispatcher `0x800e3900`, `CmdNum < 0x4b`):
    - `0x0d..0x13`: `0x80115c24..0x80116200`
    - `0x1e` (`ENC_START`): `0x80116378` (calls `start-param` `0x80118c98` at `0x8011656c`)
    - `0x1f`: `0x80116ba4`
    - `0x20`: `0x801170bc` (calls `start-param` at `0x80117268`)
    - `0x21..0x24`: `0x80117594..0x80117874`
    - `0x28`: `0x80117a1c` (calls `start-param` at `0x80117c78`), `0x29..0x2e`: `0x80117e24..0x80118734`
    - `0x36`: `0x80116370`, `0x46`: `0x8011604c`, unused slots: `0x800e4890`
  - **Secondary 75-entry PMF table `0x8019d5bc`** (stride `0x10`, dispatchers `0x800e4934` & `0x800e4a00` for `cmd_check_depend_param.cxx`), plus 41-entry cache-invalidation jump table `0x8018f1fc` (`CmdNum 0x1e..0x46`, dispatcher `0x800e39f4`).

## 6. ZIMA SABIN (`0x91130AAA`) Container Format & Loader Search

- **Container header layout (58/58 files in `sabin/`):**
  - `word[0]` (`+0x00`): `0x91130AAA` magic (LE)
  - `word[1]` (`+0x04`): `(header_size << 16) | version` — `version == 5`, `header_size` in `{0x200, 0x400, 0x580, 0x900, 0xe80}`
  - `word[2]` (`+0x08`): `(sub_count << 24) | flags` (`sub_count` in `{1, 2, 3, 5, 8}`)
  - `bytes[0x14..0x1f]` (`word[5..7]`): 12-byte ASCII container tag (e.g. `ZMAVCEPP0x00`, `SA_SMOD_0x21`)
  - `0x40..header_size`: sub-image directory (16-byte entries starting at `+0x44`: `u32 payload_offset`, `char[12] sub_tag`)
  - `payload` (`+header_size`): ZIMA/SA DSP microcode (not MIPS32), with `+4` ISA tag `0x3442` (`'B4'`, 48 files) or `0x3453` (`'S4'`, 10 files) and relative section sizes/offsets, followed by a 4-byte trailing word.
- **Loader search:** `av-cam.bin` (`0x63a71be8`, `ddl_minna_sa_SaIpDriver_base.cpp`) validates `*(u32*)r0 == 0x91130aaa`, `*(u8*)(r0+4) == 5`, and `header_size == 0x60` check via `0x63d7e1ea`. Neither `vcd_firmware.bin` nor `av-cam.bin` contains a per-container load-address table for the 58 SABIN files, and the SABIN headers carry relative offsets rather than 32-bit KSEG0/ARM load addresses. Per the strict address-pinning rule, all 58 containers remain `UNMAPPED` rather than assigning ungrounded addresses.
