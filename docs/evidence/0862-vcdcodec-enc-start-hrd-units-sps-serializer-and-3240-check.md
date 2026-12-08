# E0862: `vcdcodec` HRD Units/Timebase, `create_imola_enc_start_param` Width Parity, and SPS/PPS/Slice VTable Serializers

- **Status:** verified-offline (MIPS32LE + ARM Thumb-2 static disassembly)
- **Date:** 2026-12-07
- **Scope:** Tier 1 `#vcdcodec` (`U-01` / `F01`, `U-02` / `F03`, `U-03` / `F04`)
- **Inputs (SHA-256):**
  - `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin`: `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2` (`5,445,340` B, MIPS32LE base `0x80000000`)
  - `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (`16,674,456` B, ARM Thumb-2 base `0x635C6000`)
- **Receipt:** `artifacts/tests/tier1-vcdcodec-e0862/receipt.json`

---

## 1. `U-01` / `F01`: Numeric Units & Timebase of `venc_hrd_avc` (`0x80080b38`, `0x8007fd58`) and Rate VTable (`0x801978e0`)

1. **[C] `0x80080b38` unpacks H.264 Annex-E rate words into `0x8007fd58`:**
   - The channel-setup loop at `0x80080bc8..0x80080c10` and `0x80080c40..0x80080c84` reads `(value_minus1 + 1)` from `0x6cc`/`0x40` and `scale = word & 0xf` from `0x5c($s4)`/`0x3c($s4)`, computes `(value_minus1 + 1) << (scale + 6)` (`addiu $v0, $v0, 6; addiu $v1, $v1, 1; sllv $v1, $v1, $v0`), and passes that value on stack `+0x14` (`4($s0)` in `0x8007fd58`) in **bits per second (bps)**.
2. **[C] `0x8007fd58` HRD timebase and constants:**
   - First 64-bit `mul/div` (`0x8007fdf0` -> `jal 0x800321a0`): computes `(bit_rate * num_units_in_tick) / time_scale` -> stored at `0x18($s0)` (**bits per tick/field**), and `0x14($s0) = 0x10($s0) * 0x18($s0)`.
   - Second 64-bit `mul/div` (`0x8007fe50` -> `jal 0x800321a0`): computes `(bit_rate * 0x28($s0)) / 90,000` (`0x15f90`), where `0x8007fedc` seeds `0x28($s0) = 5,400,000` (`90,000 Hz * 60 s` in 90 kHz clock ticks) and `0x1c($s0) = 0x24($s0) = 800,000,000` bits, then clamps `0x1c($s0)` and `0x24($s0)` to `min(result, old_0x1c, 8($s0))` (`cpb_size` in bits).
   - Thus `90,000` is the **90 kHz** MPEG/H.264 clock (`Hz`), `5,400,000` is **90 kHz ticks** (`60 s`), and `800,000,000` is an initial **bit** ceiling sentinel.
3. **[C] Rate vtable (`0x801978e0`) & `0x80053f70`:**
   - Vtable `0x801978e0` binds `+0x30 -> 0x80049ba4`, `+0x34 -> 0x8004a43c`, `+0x38 -> 0x8004a3a0`, `+0x3c -> 0x8004a6d0`.
   - `0x8004a3a0` checks `lbu $v0, 0x205($s1)` (`$a0+4`), dispatches virtual `+0x10` across sub-objects `+0xec8`, `+0xfbc`, `+0x1e80`, and calls `0x80054038`.
   - `0x80053f70` clears `0x110` bytes at `$a0+8` and `0x68` stack bytes via `0x80119a04` (`memset`).
   - Remaining `F01` gap: shipped range of parameter byte `+5` (`0x2d9`) from ARM `av-cam` and `0x2f` producer.

---

## 2. `U-02` / `F03`: Codec-Side `create_imola_enc_start_param` (`0x80118c98`) Accepts Even Widths Only

- **[C] Callers:** `0x8011656c`, `0x80117268`, `0x80117c78` (no pointer refs).
- **[C] Width (`0xc($a3)`) & height (`0x10($a3)`) validation (`0x80118d2c..0x80118d64`):**
  - Width `0xc($a3)`: `addiu $v0, $v1, -0x20; sltiu $v0, $v0, 0xfe1` (range `[32, 4096]`) followed by `andi $v0, $v1, 1; beql $v0, $zero` (even parity check, error `0x3006`).
  - Height `0x10($a3)`: `addiu $v0, $v1, -0x10; sltiu $v0, $v0, 0xff1` (range `[16, 4096]`) followed by `andi $v0, $v1, 1` (even parity check, error `0x3007`).
  - Neither `0x80118c98` nor `0x8000e7f8` (`E0850`) rejects `3240×2160` (`3240` is even and in `[32, 4096]`); whether `ILCE-6100` aborts on ARM `av-cam` stride/tile setup or downstream hardware DMA remains open (`F03`, requires `ILCE-6100` dump/QEMU).

---

## 3. `U-03` / `F04`: Resolved Virtual Slot `+0x1c` (SPS/PPS/Slice Serializers) & Hardware Encode Dispatch

- **[C] `header_creator_avc` concrete vtables & slot `+0x1c`:**
  - **SPS (`NAL 7`):** vtable `0x8019933c`, slot `+0x1c` = **`0x80071c38`** — calls `0x80071200(nal_ref=1, nal_type=7)`, `0x80071438` (`u(8)` `profile_idc`, constraint flags, `level_idc`), `0x800714f4` (`write_ue`: `sps_id`, optional High-profile `chroma_format_idc`/`bit_depth` at `0x80071f74`, `log2_max_frame_num_minus4`, `pic_order_cnt_type`, `pic_width_in_mbs_minus1` at `0x80071d9c`, `pic_height_in_map_units_minus1` at `0x80071dac`), `frame_mbs_only_flag`, `direct_8x8_inference_flag`, `frame_cropping_flag` (`0x80071e8c..0x80071ec0` offsets), `vui_parameters_present_flag` -> `jal 0x800718f0` (VUI aspect ratio, timing info, NAL/VCL HRD flags), and `0x800714c0` (`rbsp_trailing_bits`).
  - **PPS (`NAL 8`):** vtable `0x80199314`, slot `+0x1c` = **`0x80072108`** (`nal_type=8`).
  - **Slice header:** vtable `0x801992ec`, slot `+0x1c` = **`0x80072840`** (`nal_type` `1`/`5`, `frame_num`, `pic_order_cnt_lsb`, ref-pic modification, QP delta).
- **[C] Per-frame encode submission (`0x8007d9cc` -> `0x80038104`):**
  - `venc_ctrl_avc` (`0x8007d7a4`) finishes by calling `0x80038104`, which locks `$s0 = $a2 + 0x10c` (`0x80112ce0`), dispatches encoder driver virtual slots `+0x40` and `+0x3c`, and unlocks (`0x80112cc4`).
  - Across `0x80000000..0x80160000`, `vcd_firmware.bin` accesses only three `0xbf0x` hardware MMIO apertures via `lui`: `0xbf070000` (`268` sites), `0xbf040000` (`29` sites), and `0xbf050000` (`6` sites), confirming hardware-offloaded slice/macroblock encoding rather than a MIPS software MB loop.
