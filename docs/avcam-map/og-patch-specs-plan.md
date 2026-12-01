# Open Gate RAM Patch Specs Plan (`dd8f8d0c`)

Offline-verified `ram_patch_ctl` `.spec` definitions for `ILCE-6400` 2.00 (`artifacts/hardware/av-cam-camera-original.bin`, SHA-256 `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`, ORIL VA base `0x635C6000`, `PA = VA - 0x60000000`).

Generated deterministically by `src/a6400/avcam/og_patch_specs.py` and verified offline by `tests/test_og_patch_specs.py`.

## 1. ORIL Identity Pin

Every `.spec` file begins with the fail-closed ORIL identity header verified by `ram_patch_ctl`:

```text
ORIL 0x035c6000 0x644f1000 0x000d0798
```

## 2. Patch B: 6K Full-Gate (`6000x4000`)

Targets `IMX284` Modes 16 (`0x1F`, 4K 24p) and 17 (`0x89`, 4K 25p) on `reglist` column 11, lifting the 16:9 vertical window clamp (`reg 0x0001: 0x41 -> 0x40`) and scaling all vertical geometry, `FE[6]`/`FE[9]`, `rcv_desc`, `size_rows`, and lockstep timing by `dy = +624` (`3376 -> 4000` active lines), protected by the `S-Ele` fault guard (`0x63907870`).

| Group | Sites | `dd8f8d0c` PA Range | Stock -> Patched | Notes |
|---|---:|---|---|---|
| `imx284_reglist` (`reg 0x0001`) | 1 | `0x0454c4a7` | `0x41` -> `0x40` | Col 11 row 1: clear 16:9 vertical window clamp |
| `imx284_reglist` (`Y_START` / `Y_SIZE`) | 4 | `0x0454c55b`..`0x0454c597` | `342 / 3396` -> `30 / 4020` | Col 11 rows 10..13 (`0x0156/0x0D44` -> `0x001E/0x0FB4`) |
| `fe_rec_0a` (`FE[6]`) | 66 | `0x03e14e96`..`0x03e152c6` | `3442 / 3392 / 5818` -> `4066 / 4016 / 6888` | 61 `+dy`, 2 `+dy/2`, 2 `+dy/4`, 1 scaled (`+0x20E`) |
| `fe_rec_19` (`FE[9]`) | 66 | `0x03e15e56`..`0x03e16286` | `3442 / 3392 / 5818` -> `4066 / 4016 / 6888` | Identical vertical scaling on `FE[9]` |
| `size_rows` (`[16, 17]+0x3C`) | 2 | `0x03e2546c`, `0x03e254b8` | `3376` (`0x00000d30`) -> `4000` (`0x00000fa0`) | Active vertical line count |
| `rcv_desc` (`rcv_a` / `rcv_b`) | 6 | `0x03e19754`..`0x03e197b0` | `3396/3392/3376/3447` -> `+624` | 6 receiver descriptor halfwords |
| `timing_ntsc` (`[16, 17]`) | 8 | `0x03e2598c`..`0x03e259b4` | `24p (862,1740)->(731,2052)`, `25p (827,1740)->(701,2052)` | Lockstep `hv1` and `hv2` (`U32` pairs) |
| `timing_pal` (`[16, 17]`) | 8 | `0x03e25b54`..`0x03e25b7c` | `24p (862,1740)->(731,2052)`, `25p (827,1740)->(701,2052)` | Lockstep `hv1` and `hv2` (`U32` pairs) |
| `s_ele_guard` | 1 | `0x03907870` | `0x603f` (`str r7, [r7]`) -> `0xbf00` (`nop`) | Prevents deliberate null-deref reboot on `S-Ele` |
| `rt_t14_bss` (`[16, 17]`) | 10 | `0x04201a14`..`0x04201af0` | `(862/827, 1740), 3376` -> `(731/701, 2052), 4000` | Live `.bss` (zero in static file; populated at boot by `0x63CF0018`) |
| **Total** | **172** | — | — | Within `ram_patch_ctl` limits (`<= 512` sites, `< 64 KiB`) |

### Unicorn Verification (Offline)

1. `REGLIST_APPLY_FN` (`0x6379D618`, `mode_idx=16`) stages `0x40` to `0x645A1FBC` (`reg 0x0001`), `Y_START=30`, and `Y_SIZE=4020`.
2. `FE_SELECTOR_MAIN_FN` (`0x63771D78`) and `FE_SELECTOR_AUX_FN` (`0x63771DE4`) for variants `10` (`0x0A`) and `25` (`0x19`) return `(+0x002, +0x00A, +0x20E) == (4066, 4016, 6888)`.
3. `RT_T14_POPULATE_FN` (`0x63CF0018`) populates `(731, 2052)` / `v_active=4000` (mode 16) and `(701, 2052)` / `v_active=4000` (mode 17).
4. `S-Ele` guard (`0x63907870`) executes `NOP` (`0xBF00`) with `r7=0` without faulting.

## 3. Patch A: Anamorphic 3:2 in `1920x1080` (`Mode 10`)

Targets HD movie recording using `IMX284` Mode 10 (`drive_key = 0x44`, `buf_sel = 0x44`, `1996x1332` full-gate 3:2 readout with `reg 0x0001 = 0x40`) squeezed/mapped into the stock `1920x1080` H.264 encoder canvas (`PAR = 27:32`, `DAR = 3:2`, no `libmpr.so` changes).

| Group | Sites | `dd8f8d0c` PA | Stock -> Patched | Notes |
|---|---:|---|---|---|
| `hd_drive_key_mode10` (`24p` A/B/fallback) | 3 | `0x03909e1c`, `0x03909e30`, `0x03909e74` | `0x2007` (`0720`) -> `0x2044` (`4420`) | `GetInfo_MainLsi` 24p HD `drive_key` -> Mode 10 (`0x44`) |
| `hd_drive_key_mode10` (`25p` A/B/C) | 3 | `0x03909f10`, `0x03909f24`, `0x03909fa6` | `0x2005` (`0520`) -> `0x2044` (`4420`) | `GetInfo_MainLsi` 25p HD `drive_key` -> Mode 10 (`0x44`) |
| `hd_drive_key_mode10` (`30p/60p` A/B/fallback) | 3 | `0x03d4da98`, `0x03d4daac`, `0x03d4dac8` | `0x2005` (`0520`) -> `0x2044` (`4420`) | `GetInfo_MainLsi` 30p/60p HD `drive_key` -> Mode 10 (`0x44`) |
| `exl_calc_crop_aspect` (`0x6376F30C`) | 1 | `0x0376f4f2` | `0x2101` (`0121`) -> `0x2100` (`0021`) | `movs r1, #1` (16:9) -> `movs r1, #0` (3:2) |
| `exl_calc_crop_aspect` (`0x63CE279A`) | 1 | `0x03ce28ae` | `0x2101` (`0121`) -> `0x2100` (`0021`) | `movs r1, #1` (16:9) -> `movs r1, #0` (3:2) |
| `camcore_mode10_uncrop` (`+0x3C`, `+0x50`) | 2 | `0x03e14450`, `0x03e14464` | `1600x1188` -> `(2008,1336,0,0,2008,1336,4,2,1996,1332)` | Uncrop `CamCore` `0x44` blocks (20 B each) |
| `camcore_mode10_uncrop` (`+0x6C`, `+0x80`, `+0x94`) | 3 | `0x03e14480`, `0x03e14494`, `0x03e144a8` | `1600x1188` -> `(2024,1336,8,0,2008,1336,12,2,1996,1332)` | Uncrop `CamCore` `0x44` + `raw_cut` blocks (20 B each) |
| `camcore_mode10_uncrop` (`+0xD0..+0xDC`) | 1 | `0x03e144e4` | `4006a404900129010000000090012901` -> `(1996,1332,499,333,0,0,499,333)` | Uncrop `CamCore` `0x44` summary (16 B) |
| `camcore_mode10_uncrop` (`max_in`) | 1 | `0x03e146a4` | `0x063704ab` `(1195, 1591)` -> `0x07bf053b` `(1339, 1983)` | `CamCore` `0x44` `+0x108+0x164+0x24` |
| `camcore_mode10_uncrop` (`output_aspect`) | 1 | `0x03e14704` | `0x00000001` (16:9) -> `0x00000000` (3:2) | `CamCore` `0x44` `+0x108+0x1E8` |
| `camcore_mode10_uncrop_tail` (`+0x208..+0x2BA`) | 10 | `0x03e1461c`..`0x03e146ce` | `1616/1188..1196` -> `2008/1332..1340` | Lift downstream `CamCore` `0x44` vertical/width tail clamps |
| `mode10_24p_timing_ntsc` (`[10]`) | 2 | `0x03e25900`, `0x03e2590c` | `1820` (`0x071c`) -> `2275` (`0x08e3`) | Lockstep `v1`/`v2` for 24p (`29.97p -> 23.976p`) |
| `mode10_24p_rt_t14_bss` (`[10]`) | 2 | `0x04201748`, `0x042017a8` | `1820` (`0x071c`) -> `2275` (`0x08e3`) | Live `.bss rt_t14[10]` `v1`/`v2` |
| `s_ele_guard` | 1 | `0x03907870` | `0x603f` (`str r7, [r7]`) -> `0xbf00` (`nop`) | Prevents deliberate null-deref reboot on `S-Ele` |
| `imx284_reglist_col12` (`Y_START`/`Y_SIZE`) | 3 | `0x0454c55c`, `0x0454c584`, `0x0454c598` | `106 / 1132` -> `30 / 1348` | Col 12 rows 10, 12, 13 (`0x006A/0x046C` -> `0x001E/0x0544`) |
| **Total** | **37** | — | — | Within `ram_patch_ctl` limits (`<= 512` sites, `< 64 KiB`) |

### Unicorn Verification (Offline)

1. `CamCore` `drive_key=0x44` lookup (`0x63771C78`) returns `0x63E14414` with all uncropped `1996x1332` blocks, `max_in=(1339, 1983)`, and `output_aspect=0`.
2. Patched `GetInfo_MainLsi` Thumb instructions (`0x63909E1C`, `0x63909F10`, `0x63909F24`, `0x63909FA6`, `0x63D4DA98`) set `r0 = 0x44`; patched `ExlHelper_CalcCrop` caller instructions (`0x6376F4F2`, `0x63CE28AE`) set `r1 = 0`.
3. `ExlHelper_CalcCrop` (`0x63CE2232` in `dd8f8d0c`) produces distinct crop output for `output_aspect = 0` (`3:2`) vs `1` (`16:9`).

## 4. Safe Live Verification Checklist (`ro_page`, Read-Only)

When explicitly authorized by the user for a supervised live camera run (`tools/native_camera/ro_page.c` via `tools/devmem_policy.py`):

1. **Pre-flight (`ram_patch_ctl check <spec>`):** Confirm `STATE=STOCK` across all sites and valid `ORIL` identity (`0x035c6000 0x644f1000 0x000d0798`).
2. **Baseline `ro_page` read (single 4 KiB page per call, max 256 B):**
   - `PA 0x04200B64..0x04200B70` (16 bytes):
     - `+0x00` (`0x04200B64`): `u32` active `drive_key` (`0x0000001F` for 4K24p, `0x00000089` for 4K25p, `0x00000044` for Mode 10)
     - `+0x04` (`0x04200B68`): `u32` previous `drive_key`
     - `+0x08` (`0x04200B6C`): `u32` pending/next `drive_key`
     - `+0x0C` (`0x04200B70`): `u8` active `mode_idx` (`16` = 4K24p, `17` = 4K25p, `10` = Mode 10)
   - `PA 0x044B02B9` (1 byte): `Lost CAMOUT_V` latch (must be `0x00` before and after).
3. **Apply & observe (`ram_patch_ctl apply <spec>`):**
   - Re-read `PA 0x04200B64..0x04200B70` to confirm expected `drive_key` / `mode_idx` is active during Movie/REC.
   - Re-read `PA 0x044B02B9` to confirm `Lost CAMOUT_V` latch remains `0x00` (if `0x01`, stop immediately and restore).
4. **Restore & cleanup (`ram_patch_ctl restore <spec>`):**
   - Confirm `STATE=STOCK` and `ram_patch_ctl check` passes.
   - Remove `/tmp_bt/ro_page` and temporary `.spec` files, then verify `/proc/uptime` is monotonic and `ping` succeeds.
