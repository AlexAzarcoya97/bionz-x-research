# E0865: `libmpr.so` QEMU XAVC S `.MP4` `ENC_START`/`stsz` Rate Propagation, `+0x87072C` `tkhd` Width/Height Writer, and `ILCE-7C` 2.03 4th-Body M2D Parity

- **Status:** verified-offline (QEMU `sony-a6400` `WbiQemuSession` + `CODEC_LIMITS=1` + ARM Thumb-2 disassembly across `ILCE-6400` 2.00 and `ILCE-7C` 2.03)
- **Date:** 2026-12-07
- **Scope:** Tier 1 `#libmpr` (`U-13` / `F02`, `U-14` / `F05`)
- **Inputs (SHA-256):**
  - `ILCE-6400` 2.00 `libmpr.so`: `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` (`12,740,352` B)
  - `ILCE-7C` 2.03 `libmpr.so`: `1ea528de5f459ea96a29b76bdb0fb5e3154d92fcad9f703b8d64510e6205b3b2`
- **Receipt:** `artifacts/tests/tier1-libmpr-e0865/receipt.json`

---

## 1. `U-14` / `F05`: End-to-End `libmpr` -> `av-cam` -> `IMOLA` `ENC_START` Propagation in QEMU

- **[C]** Running `sony-a6400` XAVC S movie recording (`CODEC_LIMITS=1`, `CODEC_REPORT`) exported a valid ISO-BMFF clip `PRIVATE/M4ROOT/CLIP/C0001.MP4` (`12,586,585` B: `ftyp` `28` B, `uuid` `148` B, `mdat` `12,582,736` B, `moov` `2,169` B, `meta` `1,504` B) with `tkhd` (`0x400080`, `ver=0`, `1920.0 x 1080.0`, raw `[0x07800000, 0x04380000]`) and `avc1` (`1920 x 1080`).
- **[C]** `IMOLA` `ENC_START` (`op 0x1E`) logged `1920x1080` @ `59.9401 fps`, `M=3`, `N=30`, `Nd=60`, `profile_idc=100`, `level_idc=42`, `target_bps=50,000,000`, `peak_bps=59,998,208`, `cpb_bits=64,000,000`, `frames=90`.
- **[C]** `qemu_codec_report.check_clips()` confirmed `vide` track `90` samples (`9,383,769` B, `1.5015 s`), `video_bps_in_clip = 49,996,805` bps (`ratio_to_target = 0.999936`, **`size_follows_bitrate = true`**).

---

## 2. `U-14` / `F05`: 4th-Body M2D & Gate 6 Parity (`ILCE-7C` 2.03 `libmpr.so`)

- **[C]** Extending `E0848`/`E0855` to `ILCE-7C` 2.03 `libmpr.so` (`1ea528de...`) resolves all `M2D` exports and `EncOpen` Gates 1–6:
  - `MprLibCore::GetPictureSize` (`0x008a45a0`, `0..0xe` `tbb` table),
  - `mxfIfo_CommonSequence::CnvRecQualityMBtoMPR` (`0x008dfa98`, `cmp r2, #0xb` + `tbb`),
  - `Gate1 MprIf::EncOpen` (`0x008a6ecc`), `Gate2 MprLib::EncOpen` (`0x0089edf0`), `Gate3 MprLibCore::EncOpen` (`0x008a4858`), `Gate4 FeaIf::EncOpen` (`0x0055d338`), `Gate5 FeaCore::EncOpen` (`0x00544c94`), and `Gate6` (`0x00375fb0`, selecting IPC command `0x1610` / `0x210` / `0x1520` at `0x00375fdc`).
- Remaining `F05` gap: `ZV-E10` and `ILCE-6100` `libmpr.so` tables remain un-staged/uncompared.

---

## 3. `U-13` / `F02`: `+0x87072C` `tkhd` Node Width/Height Writer

- **[C]** Static decode of the `E0756` `tkhd` node writer at `+0x87072C` (`40a86215...`) shows it stores `r1` (`width`) to `[r0 + 0x60]` (`+0x870746`) and `r2` (`height`) to `[r0 + 0x64]` (`+0x870738`), populates `[r0 + 0xd8]` (`tkhd` descriptor node), and invokes `+0x85700C`.
- **[C]** In the `ring_range=0x06e00000:0x08800000` QEMU trace (`4,096` ring events, `1,057` unique TBs across `0x7137bb4..0x86e0198`), neither `0x079b472c` nor `0x0797afa4` hit at the `0x07144000` reference base (indicating a shifted runtime `mmap` base or post-stop ring wrap), so capturing the runtime caller passing `r1`/`r2` to `+0x87072C` at clip close and testing arbitrary-aspect muxing remain open (`F02`).
