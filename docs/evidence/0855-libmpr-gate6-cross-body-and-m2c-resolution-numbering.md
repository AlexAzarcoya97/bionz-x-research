# E0855 - libmpr.so EncOpen Gate 6 (3 bodies) and M2C +0x6820B8 / [obj+0xC08] decode

2026-12-07. Offline Thumb-2 disassembly of `EncOpen` Gate 6 across `ILCE-6400` 2.00 (`0x35F450`), `ILCE-7M3` 4.04 (`0x35EA08`), and `ZV-1` 2.01 (`0x376614`), plus `M2C` `+0x6820B8` and `[obj+0xC08]` consumer scan in `ILCE-6400` 2.00 `libmpr.so`. No camera, USB, service mode, or network access.

## Inputs

| Body | Path | Size | SHA-256 |
| --- | --- | ---: | --- |
| `ILCE-6400` 2.00 | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so` | 12,740,352 B | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `ILCE-7M3` 4.04 | `firmware/extracted_a7m3_404/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so` | 12,516,292 B | `16b0260a33748838ba05fdb79e11392e7562052f79ed072123b1bf991bab966d` |
| `ZV-1` 2.01 | `firmware/extracted_zv1/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so` | 13,016,964 B | `9560859c777b2e238e3b86c5d84e5edb2be8c3e17222e84a9d5a7a90e2ec4be9` |

Receipt: `artifacts/tests/libmpr-gate6-m2c-2026-12-07/receipt.json`.

## Results

### 1. `EncOpen` Gate 6 across `ILCE-6400`, `ILCE-7M3` 4.04, and `ZV-1` 2.01

- Gate 6 (`0x35F450` on `ILCE-6400`, `0x35EA08` on `ILCE-7M3` 4.04, `0x376614` on `ZV-1` 2.01) is structurally identical across all three bodies (`27` `bl` calls in identical order):
  - Guards on a singleton global (returning `[r3]` immediately if non-zero), locks (`0x253f74`), logs (`0x372b84`), selects command ID (`0x1610` if `r3==0 && sb>1`, `0x210` if `r3==0 && sb<=1`, `0x1520` if `r3!=0`), allocates an IPC packet (`0x35aed4`) and `memcpy`s (`0x193d88`) `0x5c` bytes of `EncOpen` parameters (`r7+4`), sends (`0x371a88`), checks response (`0x3571f0`), unlocks (`0x253f82`), and returns `0` on pass or `4` on failure (`r4=4`).

### 2. `M2C` `+0x6820B8` identity and `[obj+0xC08]` consumer (`F04`)

- Literal-pool strings at `0x682100`/`0x682104` identify `+0x6820B8` as **`hdAvcIfo_If::GetTitleCnt()`** (`[IFO]Start hdAvcIfo_If::GetTitleCnt()` / `[IFO]End  hdAvcIfo_If::GetTitleCnt() errcode = `). It locks `[r4+8]` (`0x37`), dispatches `[r4+4]` virtual slot `+0x68` with `(ctx, category, ...)` for categories `0..3`, unlocks `[r4+8]`, and returns `errcode`.
- `GetVideoResolutionSub` (`+0x7B1698`) has 2 callers in `0x760000..0x7C0000` (`0x7b17aa`, `0x7b18a0`); `GetVideoResolution` (`+0x7B174C`) has 0 direct `bl` callers in that window.
- Scanning `0x760000..0x7C0000` for `[reg, #0xc08]` finds 3 stores (`0x766cd2`, `0x7677fc`, `0x768d98` inside `SetM2psNumberingMode`) and 1 reader (`0x7662c8: ldr.w r3, [r4, #0xc08]; cbnz r3, ... -> bl 0x7870dc` status/diagnostic emit).

## Limits and Next Boundary

- Concrete virtual slot `+0x68` implementations (`hdAvcIfo_If` subclasses) and remaining CXD90045 bodies (`ILCE-7C`, `ZV-E10`, `ILCE-6100`) remain open (`F04`, `F05`).

## Files

- `artifacts/tests/libmpr-gate6-m2c-2026-12-07/receipt.json`
- `docs/map/sources/libmpr.toml` (`E0855`, `MPR27`, `MPR28`, `F04`, `F05`)
- `docs/libmpr-map/shards/M2D_mprlib_encoder_params.json`
- `docs/map/coverage.toml` (`U-14`)
