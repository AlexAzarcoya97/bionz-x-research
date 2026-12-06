# E0841 — `ILCE-7M3` FW 4.04 (`a7m3_404`) `pa_to_va_va` & `cc_buf_idx_pa` Verification

## 1. Objective & Inputs

Close the two remaining zero fields on `a7m3_404` (`pa_to_va_va` and `cc_buf_idx_pa`) so `ILCE-7M3` FW 4.04 has full parity with `ILCE-7C` FW 2.03 (`a7c_203`) in ISP Studio profiles and `mods/ilce_7m3/FilmSimulations.mod`.

- **`libObj.so` (`a7m3_404`):** `~/a7m3-404-bins/libObj.so` (`19,825,596 B`, SHA-256 `1117453a...`, `REF_LIBOBJ_BASE = 0x05D18000`)
- **`av-cam.bin` (`a7m3_404`):** `~/a7m3-404-inputs/av-cam.bin` (SHA-256 `e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7`, `BASE = 0x035C6000`)
- **Live `-M sony-a7m3` QEMU `pmemsave` dumps (`0x035C6000`..`+0x01C00000`):**
  - `~/a7m3-404-bins/liro_dump_a.bin`, `~/a7m3-404-bins/liro_dump_b.bin`
  - `~/pp8-work/a7m3/pp_off.bin`, `~/pp8-work/a7m3/pp_8.bin`, `~/pp8-work/a7m3/pp_8_b.bin`

## 2. `pa_to_va_va` Verification (`find_pa_to_va --unicorn`)

Command:

```powershell
python -m tools.research.find_pa_to_va \wsl.localhost\Ubuntu-24.04\home\taylptrsn\a7m3-404-bins\libObj.so --unicorn
```

Observed output:

- `pa_to_va_off=0x74a760` -> **`pa_to_va_va=0x06462761`** (Thumb bit set under `REF_LIBOBJ_BASE = 0x05D18000`)
- `va_to_pa_off=0x74a790` -> `va_to_pa_va=0x06462791`
- `unicorn_null_singleton: PASS`

Wired into `apps/isp-studio/crates/bionz-target/profiles/a7m3_404.toml` and `apps/isp-studio/crates/bionz-preset/src/lib.rs` (`known_target("a7m3_404")`), enabling `has_ppf = true` (pre-PPF tiled VRAM overlay via `ppf_submit_va = 0x06452100`) in universal `TGT1` `FilmSimulations.mod` builds.

## 3. `cc_buf_idx_pa` Verification (`av-cam.bin` + Live `pmemsave` Ping-Pong)

Matching `a7c_203`'s double-buffer getter (`0x63b13fdc`, `7a447b44127800fb02307047`, [E0840](0840-a7c-203-a7m3-404-lvm2-filmsim-and-movienr-packages.md)) and `movw r0, #0x1144` (`41f24410`, matching bank stride `0x043AC9E4 - 0x043AB8A0 = 0x1144`) in `~/a7m3-404-inputs/av-cam.bin` yields a unique hit at `0x63ae887c..0x63ae8898`:

```text
0x63ae887c: 4a04       ldr   r2, [pc, #16]     ; pool 0x63ae8890 = 0x00ba4c10
0x63ae887e: f241 1044  movw  r0, #0x1144       ; double-buffer bank stride
0x63ae8882: 4b04       ldr   r3, [pc, #16]     ; pool 0x63ae8894 = 0x008c2d06
0x63ae8884: 447a       add   r2, pc            ; 0x63ae8888 + 0x00ba4c10 = 0x6468D498 -> PA 0x0468D498
0x63ae8886: 447b       add   r3, pc            ; 0x63ae888a + 0x008c2d06 = 0x643AB590 -> buf0 PA 0x043AB590
0x63ae8888: 7812       ldrb  r2, [r2, #0]
0x63ae888a: fb00 3002  mla   r0, r0, r2, r3
0x63ae888e: 4770       bx    lr
```

- `cc_out0_idx_pa - buf0_pa = 0x043AB8A0 - 0x043AB590 = 0x310` (identical to `a6400_8257`'s `0x310`).
- Live `-M sony-a7m3` `pmemsave` dumps confirm active `0 <-> 1` alternation at `PA 0x0468D498`:
  - `liro_dump_a.bin[0x0468D498] = 1`
  - `liro_dump_b.bin[0x0468D498] = 1`
  - `pp_off.bin[0x0468D498] = 1`
  - `pp_8.bin[0x0468D498] = 0`
  - `pp_8_b.bin[0x0468D498] = 1`

## 4. Repository Wiring & Offline Verification

- **Profiles & Rust unit tests:**
  - `apps/isp-studio/crates/bionz-target/profiles/a7m3_404.toml`: `pa_to_va_va = 0x06462761`, `cc_buf_idx_pa = 0x0468D498`.
  - `apps/isp-studio/crates/bionz-preset/src/lib.rs`: `known_target("a7m3_404")` updated to `pa_to_va_va: 0x06462761`, `cc_buf_idx_pa: 0x0468D498`.
  - `apps/isp-studio/crates/bionz-target/src/lib.rs`: `a7m3_404_is_verified_with_u16_ec` extended with `pa_to_va_va`, `pp_*`, `cc_out*`, and `cc_buf_idx_pa` assertions.
  - `tests/test_target_profiles.py`: `TestA7m3IspStudioProfiles.test_a7m3_404_toml_verified_with_u16_ec` updated.
- **Shipped `.mod` & Unicorn replay:**
  - `mods/ilce_7m3/FilmSimulations.mod` (`93,196 B`, single-target SMOD v2 + `LVM2`): `movie_targets[0]` word 10 (`cc_buf_idx_pa`) patched from `0` to `0x0468D498` with updated SMOD v2 `code_fnv1a_32` (`0x69879d61` -> `0x0695ee81`; SHA-256 `3bd90ac0...` -> `4fedfd42e1704485e9defe61edecebcc5e6c3539a27b60083a2cc6c2021ae055`).
  - `mods/film_sims/live_picker/test_mod_v2_unicorn.py` (`test_shipped_a7m3_404_filmsimulations_mod_u16_ec_and_movie`): asserts `cc_buf_idx_pa == 0x0468D498` and toggles `0x0468D498` between `1` (STD) and `0` (PP8); `TestLivePicker` + `TestShippedFullFrameFilmSimulations` pass in Unicorn.

## 5. Boundaries & Next Steps

- `cargo test` was not run on this Windows/WSL host (Rust/Cargo is not installed locally; CI runs the workspace Rust suite).
- Live end-to-end `-M sony-a7m3` QEMU OSD/PP8 overlay and physical `ILCE-7M3` hardware verification remain open.
