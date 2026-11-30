# Sony Binary-Mapping Blockers (`BM-1` .. `BM-7`) — Detailed Engineering Todo List

- **Aligned With:** [MASTER_PLAN.md](MASTER_PLAN.md) (`v1.6`) & [Dossier 06](dossiers/06_sony_binary_and_qemu_blockers.md) (`origin/main` == `upstream/main` `14eada64`, `HEAD 1e4f82ca`)
- **Last Updated:** 2026-11-29 (orchestrator progress sync; evidence `E9214`–`E9222`)
- **Scope:** Every Sony-side binary-mapping, safety, and host-packer dependency (`BM-1`..`BM-7`) required to unblock Milestones `M0`–`M6` for the on-device Fujifilm Film Simulation & Recipe port.

## Current Status & Blockers (2026-11-29)

**BM-1 — implementation complete; Phase A re-review OPEN at `7e9a3a65`** (changes-required; sibling plan CP-0/CP-3 pending — `make_data.py` 8.2.6.0 pin). Host work (`cc_out_pa` in BM-1.1 still open): `a6400_8257` profile + stock constants, profile-driven hook relocation, `LIVE_MAX_LOOKS 20`, page-straddle/OSD write fixes, ORIL preflight, `n_presets` guards, pack hash check, `arrivederci.c` split, and the regenerated `arrivederci_data.h` that made the whole-workspace suite pass. `color_mode_va = 0x6442D768` mapped (E9214).

**Done and reviewer-passed** (the BM-7/BM-4/BM-3/QEMU items below; `E9214`–`E9224`; E9222 superseded by E9223; workspace `cargo test` 115 passed rc=0 and Live-Picker Unicorn suite 14/14, re-run 2026-11-29 — receipts in the [E9220 addendum](docs/evidence/9220-bm3-8257-cc-lutmode-gate-and-movie-pack-gate.md#workstream-verification-receipts-2026-11-29)):

- **BM-7.1/7.3 done, 7.4 power-off half done** (+7.5 partial): PA bounds/ORIL/`n_presets` guards; CC stock save/restore with capture-once semantics and the straddle/re-arm fail-closed tests; the measured lever id `0x15010012` disarms, restores Stock and forwards the event (Playback/Mode-Dial ids open).
- **BM-4.1/4.2 host wiring done**: both 8.2.5.7 prologues located (`0x89BE9A`/`0x89BE1C`), `build_wsl.sh` target + trampoline resume words + the harness `RLC1` resume-literal guard; the camera-layout mod is built and Unicorn-passed, and a host-only diagnostic `ilce_6400_8257_qemu` variant (norandmaps VAs, probe control) was added and Unicorn-passed in CP-15. The remaining blocker is loader enablement (`SMOD_V2_FLAG_AUTO_ON` absent) plus the open `2c` receipt.
- **BM-3.1/3.5/3.4-partial done** (E9220): the movie `LutMode` gate is the CC record's byte at `[cc_out+4]` (state machine `0→tuning-compare → 1→builder → 2→publish`, builder packs into `[cc_out+0x64]`); `pack --mode movie` exists fail-closed; camera B8 bakes for `a6400_8257`.
- **QEMU instrument chain complete** (E9215/E9216/E9218/E9219/E9224): per-boot ASLR identified; `norandmaps` fixes the libObj base at `0x055D4000` with `EventManager::push` at `0x05E16598` in the **minimal** configuration only, while the E0785 media configuration fixes the base at `0x057DC000` with push at `0x0601E598` (in-boot prologue-verified, E9223/E9224); `lldb` resumes the stub (the gdb_rsp.py failure was a client artifact).

**Open review/capture debt:**

- **E9227** (auto-on enable + capture fault): reviewer pass owed.
- **E9230** (inline encode experiment): reviewer pass owed.
- **BM-7.4 Playback/Mode-Dial capture**: keyed capture round owed (the power-off half is reviewer-passed, E9225).

**Blocked, by input (in impact order):**

1. ~~**`ulogio.bin`**~~ — **resolved**: the native a6400 configuration is `artifacts/tests/ulogio-a6400-wbi.bin` (`3,772 B`, SHA-256 `a7b1aa19…0a44`, E0043/E0678), proven to boot Live View and MENU on the packaged 8.2.5.7 machine (E0785/E0786/E0789); pass `ULOGIO=artifacts/tests/ulogio-a6400-wbi.bin`. E9222 is superseded and the map now carries the link (C975). The ZV-E10 v2.03 updater was fetched during CP-12 as an unnecessary but receipted download (`firmware/downloads/Update_ZVE10V203.exe`, `38697091…`), kept in place. The original blocker text: The app framework is parked waiting for it (E9221); it comes from Sony's **ZV-E10 v2.03** public updater as `0800_appli/setting/ulogio.bin`, SHA-256 `5def1fa87d8d19e895f848572d995e377099e865ddcde37cb22d12f885eceb7e` (E9222). Stage it outside `emulators/qemu-a6400/data/` (e.g. `artifacts/tests/qemu-cp12/ulogio.bin`) and pass `ULOGIO=<path>`; gate: module-1 word `0x04353570 → 0x0118`, YUV layer on, ≥1 push hit at `0x05E16598`. *Either supply the file or authorize downloading the public updater.*
2. ~~**WSL `arm-linux-gnueabi-gcc`**~~ — **resolved**: the proven route is macOS clang@22/lld@22 (`docs/evidence/notes/ilce6400-fw200-8257-macos-patch-notes.md` §3.1/§3.4) with `-mno-movt`; the earlier attempt's only failure was the GCC-only `optimize` attribute in `fp_jpeg.h`. Original text: `bash mods/film_sims/film_post_mod/build_wsl.sh artifacts/mods/ilce_6400_8257/film_post --target ilce_6400_8257`, then drop `FilmPost_ilce6400_8257.mod` into `mods/film_sims/film_post_mod/` for the RLC1-guarded Unicorn suite.
3. ~~**Movie-variant design decision**~~ — **decided** by MASTER_PLAN §4.2 D1+D3 (per the user; `MASTER_PLAN.md` is not in this checkout): two mods from one shared multi-look live source. Remaining BM-3.5 work is the `a6400_8257` Movie variant, multi-look live emission, and `cc_out_pa`. Original text: one look per header (like Photo) or the multi-look live design (and its submenu semantics). The CLI refuses rather than invent this.
4. **8.2.6.0 `av-cam.bin` (`dd8f8d0c…`) and other-body captures** — gate the cross-build BM-3.1 comparison and all of BM-6 (deferred to `M6` by this todo).

**CP-12/CP-13 (E9223/E9224):** the native `ulogio.bin` gate passes (`ulogiod` loads, live view on); the macOS clang/lld route builds `FilmPost_ilce6400_8257.mod` (Unicorn `ilce_6400_8257` PASS) — **built, Unicorn-passed, reviewer verification pending** (staged at `artifacts/tests/qemu-cp12/filmpost-macos/`); and the media configuration's push VA is verified in-boot at `0x0601E598` (libObj `0x057DC000`), so BM-2.2's ids are captured and only the Unit `0x30001` flush side stays open.


**CP-13 (E9224):** the media configuration's push VA is now byte-verified in-boot: libObj is fixed at `0x057DC000` and `EventManager::push` at `0x0601E598` (prologue `2de9f04184b0044602af0846`; the earlier `0x0601C598` was an arithmetic slip). The hub runs (2,525 pushes): rear-panel keys emit `0x1501xxxx` press/release pairs (menu `0x15010102`/`01`, enter `52`/`51`, up `62`/`61`, down `72`/`71`, right `82`/`81`, left `92`/`91`), the power lever emits the lever-only `0x15010012`, and `0x4097`/`0x410A` never appear. The Unit `0x30001` flush sites still record 0 hits, so BM-2.2's strict-before ordering stays open; `cc_out` alternates `0x643AFB84`/`0x643AE994`, so `cc_out_pa` stays `0`.

**Commit state:** BM-1 Phase A host work is committed on `feat/bm-blockers-phase-a` at `7e9a3a65` (reviewer round 1 changes-required; remediation unreviewed at that HEAD; the sibling plan's CP-0 covers the re-review). This session's CP-12/CP-13 rounds (E9223/E9224), the E9220–E9224 records, the bionz-cli/bionz-preset movie work, the live-picker BM-7.3 changes, and the film_post compiler guards remain **uncommitted** working-tree state alongside the pre-existing tree changes.

---

## Executive Tracker

| ID | Severity | Gated Milestones | Paired QEMU Dep | Primary Files Touched | Status |
| :---: | :---: | :---: | :---: | :--- | :--- |
| **BM-1** | **CRITICAL** | `M0, M1, M4, M5` | `QM-1` | `bionz-target/profiles/*.toml`, `bionz-target/src/lib.rs`, `bionz-preset/src/smod_v2.rs`, `arrivederci.c`, `film_sim_live_payload.h`, `film_sim_live_template.{c,json}` | **Implementation complete; Phase A re-review OPEN** *(changes-required at `7e9a3a65`; sibling plan CP-0/CP-3 pending — `make_data.py` 8.2.6.0 pin; `cc_out_pa` open in BM-1.1)* |
| **BM-2** | **CRITICAL** | `M1, M4, M5` (`Hazard H01`) | `QM-2` | `film_sim_live_template.c`, `av-cam.bin` LIRO (`0x63ae4df0` / `0x645c630c`), `backup.ko` (`+0x5ec`), `docs/MOD_LOADER_V2_DESIGN.md` | **Open (QEMU ordering)** *(ids captured E9224; the Unit `0x30001` flush never runs in the packaged boot; native `ulogio.bin` resolved — E9223/C975; the ZV-E10 v2.03 fetch is unnecessary and kept only as a receipted download)* |
| **BM-3** | **CRITICAL** | `M3` (`MovieFilmSims.mod`) | `QM-3` | `S2C_isp_imaging.json`, `bionz-cli`, `lut_core/model.py`, `bionz-preset` (`BZX2`), `docs/map/sources/imaging-pipeline.toml` | **Partial** *(3.1 offline done E9220; 3.5 fail-closed; blocked on the Movie-variant decision, `cc_out_pa`, and the QEMU app boot)* |
| **BM-4** | **HIGH** | `M4, M5` (`FilmPost.mod`) | `QM-4` | `mods/film_sims/film_post_mod/build_wsl.sh`, `test_mod_v2_unicorn.py` | **Partial** *(enable solved (flags `0x2C`, auto_on/mod_on in-guest, E9227); capture fault is loader-correlated and mod-independent at n=3/arm (E9232); capture-time suspect `core_after_refresh` → `process_reload` untested; guard-only arm next; `FilmPost_ilce6400_8257.mod` built+Unicorn-passed, staged, reviewer verification pending)* |
| **BM-5** | **LOW** | Post-M3 Merge (`D1`) | `QM-3` | `bionz-target/profiles/*.toml`, `S2A_mode_sequencer.json`, `mode-activity.tsv` | **Partial** *(8.2.5.7 `PP_*` words recorded in `a6400_8257.toml`; live word + QEMU verification gated on the app boot)* |
| **BM-6** | **MEDIUM** | `M6` (Multi-Body) | `QM-5` | `ilce_6400a.toml`, `a6100.toml`, `studio_core.py`, `mlv2/*`, `zve10-function-names.tsv` | **Open** *(deferred to `M6`; needs other-body captures)* |
| **BM-7** | **CRITICAL** | `M4, M5, M6` | `QM-1, QM-2` | `mods/film_sims/live_picker/film_sim_live_template.c`, `test_mod_v2_unicorn.py` | **Partial** *(7.1/7.3 done and 7.4's power-off half done, 16/16 Unicorn; 7.2 and 7.4's Playback/Mode-Dial ids open; 7.5 partial)* |

---

## Recommended Execution Order

```mermaid
flowchart LR
    A["Phase A<br/>BM-1 (8.2.5.7 PAs + Schema + smod_v2.rs + arrivederci.c)<br/>+ QM-1 (--packaged)"] --> B1["Phase B1<br/>BM-7 (4 Live-Template Safety/Recompute Bugs)"]
    A --> B2["Phase B2<br/>BM-2 (LIRO -> backup.ko 0x30001 H01 Guard)<br/>+ QM-2"]
    A --> B3["Phase B3<br/>BM-4 (8.2.5.7 WriteStill/EncodeStill)<br/>+ QM-4"]
    A --> C["Phase C (Parallel w/ M0-M2)<br/>BM-3 (Movie S-Log3 LutMode + Level/ConvSD)<br/>+ QM-3"]
    B1 --> M4["M4 & M5<br/>Hardened Photo/Post Mods + Headless QEMU"]
    B2 --> M4
    B3 --> M4
    C --> M4
    M4 --> D["Phase D (Post-M3 / M6)<br/>BM-5 (Mode Flag -> Merge D1) & BM-6 (Multi-Body)"]
```

---

## `BM-1` [CRITICAL — `M0, M1, M4, M5`]: `ILCE-6400` Dual-FW-2.00 Split (`8.2.5.7` vs `8.2.6.0`), `arrivederci.c` Bug & `bionz-target` / `smod_v2.rs` Fixes

### Why It Blocks
- Packaged QEMU (`emulators/qemu-a6400/data/`) boots Sony's public retail updater **`8.2.5.7`** (`av-cam.bin` `90d515cf...`), whereas `a6400.toml`, `FilmSimulations.mod`, and `FilmPost.mod` target captured **`8.2.6.0`** (`dd8f8d0c...`, shifted by `+0x16C64` in EC/FC/Rec31 and `+0x1CD02` in `RefAdr[0]`).
- `smod_v2.rs` clones `8.2.6.0` `LIVE_TEMPLATE_MOD` without patching the `SmodV2Hook` target VA/bytes/`RLC1` for other targets, and `arrivederci.c:24-27` currently mixes `8.2.6.0` and `8.2.5.7` addresses in its default `#else` branch.

### Already Verified Inputs & Addresses (`8.2.5.7`, `90d515cf`)
- `ORIL` header (`PA 0x035C6000 + 0xB8 / 0xBC`): `0x644D3380` / `0x000CEE64` (`8.2.6.0` = `0x644F1000` / `0x000D0798`)
- Photo `EC_GAMMA_STOCK`: `PA 0x03e3e6cc` (`-0x16C64` vs `8.2.6.0` `0x03e55330`)
- Photo `FC_GAMMA_STOCK`: `PA 0x03e784f0` (`-0x16C64` vs `8.2.6.0` `0x03e8f154`)
- Movie `Record-31 S-Log3 EC`: `PA 0x03e3c9d8` (`[0x1500, 0x2100, 0x29c0, 0x3040, ...]`, `-0x16C64` vs `8.2.6.0` `0x03e5363c`)
- `RefAdr[0]`: `PA 0x04490025` (`8.2.6.0` = `0x044ACD27`); Photo `CC_TUNING`: `PA 0x0442d8c2`; Movie `CC_TUNING`: `PA 0x0442d8b8`
- `libObj.so` `EventManager::push(Event*, bool)`: `0x0655a598` (`+0x70` vs `8.2.6.0` `0x0655a528`, [8.2.5.7 patch notes](docs/evidence/notes/ilce6400-fw200-8257-macos-patch-notes.md#L95))

### Todo Checklist
- [ ] **`BM-1.1` Locate remaining `8.2.5.7` ISP PAs from binary content & live QEMU RAM:**
  - Verify `color_a0_pa` (`STOCK_A0` `[1241,-205,-12,62,1116,-154,30,-251,1245]`), `color_a1_pa` (`STOCK_A1`), `color_b2_pa` (`STOCK_B2`), Movie `color_b8_pa`, `cc_out_pa`, and `color_mode_va` (`0x6444a044` equivalent) in `emulators/qemu-a6400/data/av-cam.bin` (`90d515cf...`) and confirm in live QEMU RAM via QMP `pmemsave`.
    - CP-5 outcome ([E9214](docs/evidence/9214-cp5-8257-live-cc-tuning-and-color-mode-structure.md)): `color_mode_va = 0x6442D768` is mapped (it matches 8.2.6.0 `0x6444A044` at every offset checked, six fields); `cc_out_pa` stays open — the next experiment is a bounded `tcg_trace` observer on `0x63D8FEC6` entry to read `r1 = ctx + 0x58` and resolve `ctx + 0x64`.
- [x] **`BM-1.2` Extend `bionz-target` profile schema (`apps/isp-studio/crates/bionz-target/`):**
  - Done for the **schema only** (E0792): `TargetProfile` and `profiles/a6400_8257.toml` declare the ORIL, event-push, WriteStill/EncodeStill, OSD and Movie fields; `color_mode_va` was added from E9214. The profile leaves `osd_a_pa`/`osd_b_pa`/`write_still_va`/`encode_still_va` **unset** on 8.2.5.7 (its own comment says so), and the verified WriteStill/EncodeStill VAs `0x079DFE9A`/`0x079DFE1C` live in the film_post_mod target table (`mods/film_sims/film_post_mod/test_mod_v2_unicorn.py`, `TARGETS['ilce_6400_8257']`), not in the profile. Address population is tracked under BM-4.2.
  - Add fields to `TargetProfile` (`src/lib.rs`) and `profiles/*.toml`: `oril_b8`, `oril_bc`, `event_push_va`, `event_push_orig_bytes`, `write_still_va`, `write_still_orig_bytes`, `encode_still_va`, `encode_still_orig_bytes`, `osd_a_pa`, `osd_b_pa`, and Movie PAs (`record31_ec_pa`, `color_b8_pa`, `movie_cc_pa`, `cc_out_pa`).
- [x] **`BM-1.3` Add `a6400_8257.toml` + `stock_a6400_8257.rs` + host `pack` hash check:**
  - Done (E0792): `a6400_8257.toml` (`addresses_known = true`, `avcam_sha256 = 90d515cf…`), stock constants emitted, and `bionz-cli pack` fails closed on an `avcam_sha256` mismatch (`bionz-cli/src`, `toolchain` tests).
  - Create `apps/isp-studio/crates/bionz-target/profiles/a6400_8257.toml` with `addresses_known = true` and `avcam_sha256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"`.
  - Run `emit_stock_rs.py` (or equivalent) against `90d515cf` to emit verified stock constants (`FLAG_SYNTHETIC_STOCK` stays forbidden).
  - Add a fail-closed check in `bionz-cli pack` verifying each `.bzlook`'s `avcam_sha256` matches the selected target build.
- [x] **`BM-1.4` Fix cross-build PA bug in `mods/arri_isp/arrivederci/arrivederci.c:24-27`:**
  - Done (E0792): `#elif defined(TARGET_A6400_8257)` branch keeps the 8.2.5.7 `GAMMA_PA`/`CC_TUNING_PA`/`REFADR0_PA` separate from the 8.2.6.0 `COLOR_PA`; `make_data.py --from-v5-mod` regenerates the build header.
  - Split `#ifdef TARGET_A6400_8257` vs `8.2.6.0` cleanly so `GAMMA_PA`/`COLOR_PA` (`8.2.6.0` `0x03e5363c`/`0x0444b1d4`) are never mixed with `8.2.5.7` `CC_TUNING_PA`/`REFADR0_PA` (`0x0442d8b8`/`0x04490025`).
- [x] **`BM-1.5` Fix `smod_v2.rs:523-553` multi-target hook patching & raise `LIVE_MAX_LOOKS`:**
  - Done (E0792): `SmodV2Hook` target VA, 12-byte `orig_bytes` and `RLC1` word come from `TargetProfile`; `LIVE_MAX_LOOKS` is 20 (`film_sim_live_payload.h:20`) and the hardcoded `16` is gone.
  - Patch `SmodV2Hook` target VA, 12-byte `orig_bytes`, and `RLC1` literal word from `TargetProfile` instead of leaving `8.2.6.0`'s `0x0655a528` hardcoded.
  - Remove the hardcoded `16` at `smod_v2.rs:549` (use `LIVE_MAX_LOOKS + 1`), raise `LIVE_MAX_LOOKS` `15 -> 20` in both `mods/film_sims/live_picker/film_sim_live_payload.h` and `smod_v2.rs:36` (`MLV2` `1 MiB` cap confirmed at `core.c:441`), and rebuild `film_sim_live_template.{mod,json}`.
- [x] **`BM-1.6` Fix `write_table()` 4 KiB page-straddle drop & parameterize `OSD_A`/`OSD_B`:**
  - Done (E0792): `write_table()` splits across two pages with end bounds and no torn write; `osd_a_pa`/`osd_b_pa` come from the payload; Unicorn cases `test_write_table_straddles_a_page_boundary`, `test_second_page_map_failure_leaves_the_table_untouched`, `test_osd_base_comes_from_the_payload`.
  - Update `write_table()` in `mods/film_sims/live_picker/film_sim_live_template.c:163-166` to split across 2 pages (matching `write_refadr_bytes`) instead of silently returning when `off + n*sz > 4096`.
  - Move hardcoded `"23a80000"` / `"23b16000"` (`find_osd_maps`, `lines 141-146`) into `live_payload->osd_a_pa` / `osd_b_pa`.

### Verification Criteria
- `cargo test --manifest-path isp-studio/Cargo.toml --workspace -q` passes with `a6400_8257` + 20-look packing + hook relocation assertions.
- Unicorn test proves `write_table()` across a `0x...FF8` page boundary writes all bytes cleanly across both 4 KiB pages.

---

## `BM-2` [CRITICAL — `M1, M4, M5` `Hazard H01`]: `av-cam.bin` (LIRO) -> `backup.ko +0x5ec` Unit `0x30001` (`0x6444a044`) Protection

### Why It Blocks
- [E0555](docs/evidence/0555-arrivederci-menu-exit-recompute-and-cc8-refill.md) and [MOD_LOADER_V2_DESIGN.md](docs/MOD_LOADER_V2_DESIGN.md#L364-L450) prove **`av-cam.bin` (LIRO)** writes `0x6444a044` (Backup Unit `0x30001`: `A0/A1/B2/B8` + `CC_TUNING_PA`) **directly into `backup.ko +0x5ec`** via both `Backup_write_multi` (`+0x1940`) and `Backup_write` (`+0x167c`).
- **Critical Architecture Fact:** Hooking user-space `libbackup.so` alone does **not** intercept `av-cam.bin -> backup.ko` Unit `0x30001` writes. Furthermore, `MLV2 core.c:776-783, 1225-1233` never calls `off_off` on power-off, and setting `off_off != 0` on `ACTION` (`smod_flags = 20`) breaks `FSL1` live status and second-click re-entry.

### Already Verified Inputs & Addresses
- `0x6444a044` is index `1` (Unit `0x30001`) in backup list `0x64561440`, reached by `av-cam.bin` sites `0x638ffbfc..0x639004f4` (`CamShadowWriteBackupAll`, `MRWriteBackup`, `Backup_write_multi`, [E0505](docs/evidence/0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md#L1602-L1605)).
- `service-roots.tsv` (`E1895`) pins `8.2.5.7` LIRO backup thunks (`Backup_write_async 0x635dd6a4`, `Backup_write_multi_async 0x635dd6c4`, `Backup_sync_all 0x635dd700`).
- `MOD_LOADER_V2_DESIGN.md:419-450`: LIRO matrix-source selection at `0x63ae4df0` already has a verified Unicorn replay substituting `B8` cleanly without touching `0x6444a044`.

### Todo Checklist
- [ ] **`BM-2.1` Lock `off_off == 0` on `ACTION` picker & document `libbackup.so` non-sufficiency:**
  - Keep `off_off == 0` in `film_sim_live_template.json` and `smod_v2.rs` tests (`R1` retired).
- [ ] **`BM-2.2` Map `EventManager::push` power-off event (`OFF_BY_KEY`) & live shutdown ordering (paired with `QM-2`):**
  - Identify the exact `EventManager::push` event ID(s) emitted when the power lever moves to OFF (`OFF_BY_KEY` / shutdown sequence vs `SET_POWER_OFF_DETECT` `0x4097` / `SET_POWER_STATUS` `0x410a`).
  - Trace in QEMU (`power-off=true` + `pmic-reset=on` + `PERSIST_EMMC_OVERLAY`) whether `live_event_push` receives the power-off event **strictly before** `av-cam.bin` calls `CamShadowWriteBackupAll(0x30001)` -> `backup.ko +0x5ec`.
  - CP-6 outcome ([E9215](docs/evidence/9215-cp6-8257-power-off-event-and-backup-ordering-dead-end.md)): **dead end on the CP-5 boot.** A TCG observer showed the page holding `EventManager::push` (`0x0655A000..0x0655B000`) never executes in the packaged 8.2.5.7 still-standby boot (0 probe hits; empty page ring while an av-cam probe fires), a bounded QMP read of PA `0x0055A598` returns `00…00 a0 a5 55 60 …` rather than the verified prologue, and holding the lever OFF for 241 s produced no push, no `0x638FF564`/`0x639004EA`/`0x638F54DC` flush hit and no guest shutdown. Next: CP-8 ([E9216](docs/evidence/9216-cp8-8257-libobj-mapping-and-aslr-anchor.md)) found the library is ASLR-placed per boot, so resolve the base with the shell and probe `base + 0x842598` instead of the fixed anchor. CP-9 ([E9218](docs/evidence/9218-cp9-gdbstub-breakpoints-and-bm22-retry-negative.md)) armed exactly that VA with gdbstub breakpoints but the stub never resumed the guest. Round 2 ([E9219](docs/evidence/9219-cp9-norandmaps-fixed-base-and-push-never-runs.md)) fixed the base with `norandmaps` (`0x055D4000` in three boots). Boot-window negative: `hot` 703, push 0 at `0x05E16598` in the same boot that read the base. Key window is not interpretable: six MENU keys gave push 0 with `hot` 2,887 in the same boot, but key delivery to the app is unverified (no display device for screendump; PP/color-mode words unchanged; the /proc/interrupts attempt stalled), so the zero does not show that the hub ignores keys. The stub does resume under `lldb` (VPH 6->7); only the shared Rsp client failed. CP-11 ([E9221](docs/evidence/9221-cp11-app-ui-gated-on-ulogio-input.md)): the hub stays dead in both the packaged and the powered sub-micro variants (0 push hits with a live `hot` control, `ulogiod init failed`, YUV layer off) and `im.elf` sits in 4u/OSAL waits; the missing input is `/setting/ulogio.bin` from the ZV-E10 updater (`5def1fa8…`), absent from this checkout, so BM-2.2/2.3/2.4, BM-7.4 and BM-3.2/3.3 all wait on that one file. CP-12 ([E9222](docs/evidence/9222-cp12-ulogio-input-absent-from-repo.md)) confirms the file is not in the repo and not derivable: it must come from the ZV-E10 v2.03 updater as `0800_appli/setting/ulogio.bin` (SHA-256 `5def1fa8…`), staged outside `emulators/qemu-a6400/data/` and passed as `ULOGIO=<path>`; the exact recipe and the `0x04353570 -> 0x0118` gate are in E9222. Next: a rendering boot (Live View or `STILL_CAPTURE=1`) with the fixed probe, a verified key path, and lldb as the breakpoint driver.
  - CP-13 outcome ([E9224](docs/evidence/9224-cp13-hub-live-power-off-ids-and-cc-out-pointers.md)): **ids captured; flush side open.** The media boot fixes libObj at `0x057DC000`; `EventManager::push` is `0x0601E598`, prologue verified in-boot (`run2`/`run3`/`run8`) and against `libObj.so` offset `0x842598`. 2,525 pushes: keys emit press/release pairs (menu `0x15010102`/`0x15010101`, enter `0x15010052`/`0x15010051`, up `0x15010062`/`0x15010061`, down `0x15010072`/`0x15010071`, right `0x15010082`/`0x15010081`, left `0x15010092`/`0x15010091`); the power lever emits the lever-only `0x15010012` (first window ids `0x15070010`, `0x15070190`, `0x15010012`), and the screen goes to 0 non-black with no guest reset (one banner, monotonic timestamps). `0x4097`/`0x410A` are absent. The three flush sites record 0/0/0 hits, so the power-off push precedes nothing that flushes: strict-before is neither violated nor confirmed until a boot runs `CamShadowWriteBackupAll`.
- [ ] **`BM-2.3` Implement & verify synchronous pre-shutdown stock restore:**
  - If `BM-2.2` confirms strict pre-flush ordering, restore stock `EC/FC/A0/A1/B2/B8/CC_TUNING_PA/RefAdr[0]` synchronously inside `live_event_push` on power-off, and prove in QEMU (`QM-2`) that `/setting/Backup.bin` persists **stock** `0x6444a044` across cold reboot even if a Fuji look was active.
- [ ] **`BM-2.4` Qualify structural crash-proof H01 protection (long-term / fallback):**
  - Extend the `0x63ae4df0` LIRO matrix-source isolation Unicorn replay (`MOD_LOADER_V2_DESIGN.md:419-450`) from `B8` to `A0/A1/B2/CC_TUNING` (or locate a verified-free 9 KiB LIRO region for GOT `0x645c630c` redirect) so `0x6444a044` is never mutated in RAM — **or**, if `BM-2.2` finds mid-session `Backup_write(0x30001)` races, implement a Unit-`0x30001`-only `backup.ko +0x5ec` guard (never blanket `Backup_save = 0`).

### Verification Criteria
- QEMU live `power-off` -> reboot receipt proving `/setting/Backup.bin` holds byte-exact stock `0x6444a044` values after powering off with a non-stock look active.
- **Safety Gate:** Zero physical camera runs (`M6`) until `BM-2` passes in QEMU (`QM-2`).

---

## `BM-3` [CRITICAL — `M3` `MovieFilmSims.mod`]: Movie `S-Log3` `LutMode != 0xFF` (`Varijanta B`) & `Level`/`ConvSD`/YCbCr Dispatch

### Why It Blocks
- [E0612](docs/evidence/0612-live-a6400-4k-slog3-cc-refadr-state.md) proved that in live 4K Movie `S-Log3`, `RefAdr[0..2]` stay all-zero (`LutMode = 0xFF`). Passive `RefAdr[0]` writes do nothing unless Movie `LutMode` is enabled.
- [S2C_isp_imaging.json](docs/avcam-map/shards/S2C_isp_imaging.json) is `153/156` `UNMAPPED`, and [E1788](docs/evidence/1788-avcam-color-lut-and-gamma-inverse.md) explicitly left mode dispatch, `Level` scaling, and `ConvSD` BT.601↔BT.709 conversion open.

### Already Verified Progress (Synced `14eada64`)
- `E1788` (`SPEC_READY`): `5×9×9` `CC:` node packer (`0x63ad04dc`, permutation `0x63e69238`, 3-plane 405 B at `0x63ad0eb4`, 2D 81 B at `0x63ad0f74`) & EC gamma inverse (`0x63ba8d24`).
- `E1791` (`SPEC_READY`): EC work-table materializer (`0x63ba8214`), curve-ID gate (`0x63ba8158`), preset selector (`0x63ba8ba8`: Mode 28 -> 9/10, Mode 31 -> 10/11/12).
- `E1805` (`SPEC_READY`): Q10 matrix composition (`0x63d921b4`: `(sum + 512) // 1024`), Q16 col gains (`0x63d92154`), Q8 row gains (`0x63d9226a`).

### Todo Checklist
- [x] **`BM-3.1` Decompile `CC:` mode dispatch & LUT builder (`8.2.5.7` `90d515cf` + `8.2.6.0` `dd8f8d0c`):**
  - Trace `FUN_63ad0520` (`CC: LutMode Change MOV/MON`), `FUN_63ad0930` (`CC: Create3DLUT`), and `FUN_63ad0fc8` (`E0505`) in Ghidra/Capstone.
  - Done offline for 8.2.5.7 ([E9220](docs/evidence/9220-bm3-8257-cc-lutmode-gate-and-movie-pack-gate.md)): `0x63AD0FC8` gates on `[cc_out+4]` (`0xFF` bypass), dispatches on `(LutMode>>5)&3`, and runs the `ctx+0x27` state machine `0→0520 → 1→0930 → 2→0x63D91F12`; the builder packs 5×9×9 through `0x63AD04DC` into `[cc_out+0x64]`. The 8.2.6.0 image is **not** in this checkout, so no cross-build claim; the tuning-word → `LutMode` link stays dynamic (BM-3.2).
- [ ] **`BM-3.2` Resolve `Varijanta B` Movie `S-Log3` `LutMode` activation:**
  - Prove via Unicorn + QEMU (`QM-3`, `MOVIE_CODEC_HLE=1`, `PP8/PP9`, `pmemsave` of `0xFE100000`) whether patching `CC_TUNING_PA` (`0xFFFF -> 0x0000`, `arrivederci.c:204-209`) activates `FUN_63ad0930` eSRAM `5×9×9` packing in 4K `S-Log3` or if a `Varijanta B` RAM hook/table patch is required.
- [ ] **`BM-3.3` Verify live `Level`, `ConvSD`, and BT.601 vs BT.709 YCbCr coefficients:**
  - Read live `Level` (`*param_1 + 0x29`: `>= 8` vs `(Level * delta) >> 3`) and `ConvSD` (`cc_out + 0x69`) in Still Standard and Movie `S-Log3`; update `apps/lut-converter/lut_core/model.py` if hardware diverges from `BT.709`.
  - CP-13 sample ([E9224](docs/evidence/9224-cp13-hub-live-power-off-ids-and-cc-out-pointers.md)): the still/live-view `cc_out` record reads `+0x69` ConvSD `0x00` and `+0x04` LutMode `0x02`; Movie `S-Log3` and `Level` (`+0x29`) were not sampled, so the BT.601/709 question stays open.
- [ ] **`BM-3.4` Map `8.2.5.7` Movie `B8` (`COLOR_PA`), live copies (`+0x12c`/`+0x686`), & `CC_OUT` PA; bake `B8` into `BZX2`:**
  - Locate `B8` (`STOCK_B8` `0x0444b1d4` equivalent) and `CC_OUT` on `8.2.5.7`, and bake camera `B8` into `BZX2` (`E0686`/`E0687` currently leave `base_matrix = None`).
  - Partial ([E9220](docs/evidence/9220-bm3-8257-cc-lutmode-gate-and-movie-pack-gate.md)): `bionz_preset::bake_camera_b8` fills the verified `STOCK_B8` `[1181,-188,31,51,1024,-51,118,-356,1263]` into tables that lack it for `a6400_8257`, and refuses targets without a bundled B8; no shipped preset carries an `a6400_8257` Movie variant yet, and `CC_OUT` stays unmapped.
- [ ] **`BM-3.5` Unlock `bionz-cli pack --mode movie` & update map/evidence:**
  - Enable `pack --mode movie` for `MovieFilmSims.mod`, write a new `E07xx` evidence record, and update `docs/avcam-map/shards/S2C_isp_imaging.json` + `docs/map/sources/imaging-pipeline.toml`.
  - Partial ([E9220](docs/evidence/9220-bm3-8257-cc-lutmode-gate-and-movie-pack-gate.md)): `pack --mode movie` exists and is fail-closed (one look, Movie variant required, `record31_ec_pa`/`color_b8_pa`/`movie_cc_pa`/`cc_out_pa` required, camera B8 baked when missing) with seven unit tests; it cannot succeed for any bundled target yet because no preset carries an `a6400_8257` Movie variant and `cc_out_pa` is still unset (BM-3.3/3.4). The map area is updated; the shard JSON is unchanged (no new image address).

### Verification Criteria
- Unicorn + QEMU QMP `pmemsave` dump of `0xFE100000` (eSRAM) showing non-zero `5×9×9` packed LUT nodes in `PP8/PP9 S-Log3` mode, plus `bionz-cli pack --mode movie` unit tests passing.

---

## `BM-4` [HIGH — `M4, M5` `FilmPost.mod`]: `MprIf::WriteStill` & `EncodeStill` Hook VAs on `a6400_8257` & Multi-Body

### Why It Blocks
- `mods/film_sims/film_post_mod/build_wsl.sh` maps only `a6400` `8.2.6.0` (`0x079d0a1a` / `0x079d099c`) and `ilce_6400a` `1.01` (`0x07e3fbe6` / `0x07e3fb68`). Retail `8.2.5.7` `libmpr.so` (`40a86215...`) `.text` shifts `+0xF480`, so `FilmPost.mod` fails closed in packaged `2c` QEMU.

### Todo Checklist
- [ ] **`BM-4.1` Locate `MprIf::WriteStill` & `EncodeStill` in retail `8.2.5.7` `libmpr.so` (`40a86215...`):**
  - Host wiring done (E0756 and `docs/evidence/0757-opengate-a1-captured-libmpr-hooks-and-fast-loop-kit.md` + prologue tests): both 12-byte prologues located at file offsets `0x89BE9A` / `0x89BE1C` and asserted offline by `TestUpdaterLibmprPrologues`; the ARM build is done via macOS clang/lld@22 and is **built, Unicorn-passed, reviewer verification pending**.
  - Use `tools.research.symbol_index` / `readelf` / disassembly on `libmpr.so` to extract exact VAs and 12-byte Thumb prologues (never apply a blind `+0xF480` offset without prologue verification).
- [ ] **`BM-4.2` Add `ilce_6400_8257` target to `FilmPost.mod` & verify in Unicorn + QEMU `2c`:** **State: QM-4 receipt open, limited by the ~36 s nfc deadline and a 50 % dispatch loss, not by the shim cave** (E9235 withdrew the cave suspicion; E9238/E9240 confirmed dispatch at a ~19-21 s shutter; E9241 measured ~3 batches/s over a 63-batch pass).
  - Host wiring done: `build_wsl.sh` target case, `#elif defined(TARGET_A6400_8257)` trampoline resume words, and the harness `RLC1` resume-literal assertion; the ARM build is done on macOS clang/lld@22 and is **built, Unicorn-passed, reviewer verification pending** (`artifacts/tests/qemu-cp12/filmpost-macos/FilmPost_ilce6400_8257.mod`, SHA-256 `cca86ce5…4483`); the QEMU `2c` receipt remains open.
  - QM-4 attempt ([E9226](docs/evidence/9226-qm4-filmpost-2c-negative-loader-enable-and-capture-exception.md)): **negative.** The stock `2c` capture passes (`DSC00001.JPG` `695506d6…`, `819,200 B`, `6000x4000`); the MLV2 guard check/install and `core_load` succeed, but FilmPost is never enabled (`auto_on`/`mod_on` absent, no `fp_on`), and the loader-resident capture ends in a guest vector exception. Under `norandmaps` libmpr is at `0x06D00000`, not the declared `0x07144000`; the loader rebases RLC1 words by (actual − reference), so the camera-layout VAs land on `0x0759BE9A`/`0x0759BE1C` there and the layout is boot-specific rather than wrong. The QEMU `2c` receipt stays open.
  - QM-4 enable round ([E9227](docs/evidence/9227-qm4-filmpost-auto-on-enable-and-capture-fault.md)): **enable solved, capture open.** The `--auto-on` rebuild (flags `0x2C`, `e0b8d481…8c25`, Unicorn PASS) makes the loader log `mod_on`/`auto_on` and `fp_on`; the RLC1-rebased hook patches at `0x0759BE9A` (`0759b000-0759c000 rwxp`). A capture-valid shutter (settle 24/30/45 s) then faults (vector exception at 0x0, `__bug` `0x60111104`, NFC task; run 3 also hit `cxd4115-wdt` and rebooted) before any `fp_jpg`/JPEG; settle 8 s is ignored. The QEMU `2c` receipt stays open.
  - QM-4 fault isolation ([E9228](docs/evidence/9228-qm4-fault-isolation-hook-executes-environment-race.md)): **hook executes (log-only); the full build does not dispatch at a 24 s settle.** The log-only rebuild (`63e087f9…456b`) runs the handler and captures (`b14a3cb9…`). The 8-run matrix at settle 24 (4 both-hooks `d977d235…8010`, 4 WriteStill-only `9a8ce620…3b0c`) produced no `fp_jpg`/JPEG: the both-hooks build never logged an entry, the WriteStill-only build logged `fp_ws_enter` in 3/4 but never `fp_ws_after_process`; faults are `nfc_rsrc_event_`/`__bug` (6), `uipc_dumper` (1), `UTIMER0` (1), distinct from the stock `UTIMER1` signature. The patch jump/trampoline is proven; the pipeline is not exonerated and the "race" stays a hypothesis. Receipt open.
  - QM-4 pipeline bisect ([E9229](docs/evidence/9229-qm4-pipeline-bisect-worker-batch-then-fault.md)): **stage isolated.** The WriteStill-only staged build logs stages 01-10 and `fp_spawn=3`/`fp_futex_wait=3`/`fp_futex_got=3` in all three settle-24 runs, then faults (nfc `__bug` x2, `UTIMER0` x1) before stage 11; the spawn and first batch wait are proven, the post-first-batch encode loop is the faulting stage, and no `fp_jpg`/JPEG exists. The Unicorn harness stubs `clone`, so the worker path is untested there. Receipt open.
  - QM-4 inline experiment ([E9230](docs/evidence/9230-qm4-inline-encode-experiment-pool-exonerated.md)): **worker pool exonerated.** With `FP_FORCE_INLINE` (no clone/futex) the pipeline logs stages 01-10 + `fp_spawn=0` in all three runs, then faults (UTIMER x2, nfc __bug x1) before stage 11; the per-iteration build runs ten batches and faults inside `fp_process_batch_slice` at `my0=80` (UTIMER, 18.90). The fault follows the loop's load in the guest timer thread; no `fp_jpg`/JPEG. The QEMU `2c` receipt stays open.
  - QM-4 stock control ([E9231](docs/evidence/9231-qm4-stock-sustained-capture-control.md)): **mod-load-correlated.** Three settle-24 stock captures (no MLV2/mod) complete with no guest fault (max guest ts 10.7/12.0/29.9; two stock JPEGs `6eea5c36…`/`da0e9d6e…`, 819,200 B), while the modded runs fault in the same environment. The worker pool (E9230) and pipeline (E9229) are exonerated as the root cause; the blocker is the MLV2 loader's guest interaction under capture load (or the environment under that combined load). Next: loader-only, no mod, settle 24 x3. The QEMU `2c` receipt stays open.
  - BM-4.2 loader-arm matrix ([E9232](docs/evidence/9232-bm42-loader-arm-matrix.md)): **loader-only arm faults.** Loader only (no mod) faults 2/3 (UTIMER3 19.08, nfc __bug 36.45; one clean 20-poll run); loader + mod present but off (flags `0x24`) faults 3/3 (nfc, UTIMER3, liro-kliro 15.35); loader + auto-on mod (flags `0x2C`) faults 3/3 (nfc ×2 34.30/34.66, UTIMER2 23.94, one watchdog/reboot). Stock is 0/3 (E9231). The fault class is mod-independent (loader-only arm 2/3, directional vs stock 0/3, Fisher p≈0.4; B3 was a pre-shutter settle fault; B/C 3/3 consistent). The enabled mod's handler never ran, so pipeline/pool exoneration cites E9229/E9230. The capture-time loader suspect is `core_after_refresh` → `process_reload` (core.c:900-918) — untested; first experiment = the guard-only arm. The QEMU `2c` receipt stays open.
  - BM-4.2 guard-only arm ([E9233](docs/evidence/9233-bm42-guard-only-arm.md)): **MLV2 tooling without the core still faults.** Guard `check` hooks=stock -> `install` (FREEZE/RESUME 172 threads in run 1, 173 in runs 2-3; shim `07dbc800..07dbcd0c`; hooks `07dbcc1d,07dbcc6d,07dbcc7d`; two rectangle slots `RECT_TBL1_SLOT6`+`RECT_TBL2_SLOT6`; `view_bias` `fc6d7000`/`fc6d7000`/`fc2c7000`), no `core.bin`, no mod, no MENU press. Three settle-24 runs: run 1 clean with no JPEG; run 2 `UTIMER0` at 12.83 after a 819,200 B JPEG; run 3 `nfc_rsrc_event_` at 36.40, no JPEG, the monitor receiving a pending poll command (so the fault is inside the window; the `monitor:false` receipt field is a console-flush race). 2/3 vs stock 0/3 is weak alone (Fisher two-sided p~0.4); the claim rests on E9232's loader+core 3/3 and is phrased as consistent-with, with the core not required. Every arm also carries the freeze/poke/resume transient, so this matrix does not separate the persistent patch from it. Next: arms R and F ([E9234](docs/evidence/9234-bm42-restore-and-zero-write-arms.md)).
  - BM-4.2 arms R and F ([E9234](docs/evidence/9234-bm42-restore-and-zero-write-arms.md)): **hook jumps not required; transient not sufficient.** R installs then restores the three stock hook sequences and both rectangle slots under the guard's freeze protocol (`RESTORED hooks=stock rect_slots=2`; post-check `hooks=stock shim=shim`), so only the shim cave persists - yet it faults 2/3 (`UTIMER3` 13.26 after a 819,200 B JPEG; `nfc_rsrc_event_` 36.10; one clean with JPEG). The live `/proc/<pid>/mem` re-poke does not take effect (post-check stays `hooks=v2`; the guest has no `od`/`tr`), so restores must ride the guard's `ptrace` path. F writes nothing (`SKIP_POKE`, `changed=0`, post-check `hooks=stock shim=zero`) and faults 1/3 (`nfc_rsrc_event_` 36.49 interrupting the last poll; two clean JPEG runs). Fisher two-sided: R vs F p=1.0, R vs stock 0/3 p=0.4, F vs stock p=1.0, so at n=3 the hook jumps and rectangle slots are not required and the transient alone does not reproduce the rate, but is not proven inert. Remaining R-specific suspect: the shim cave (`0x50c` bytes inside the executable `libtestcmd.so` mapping, `maps_ok`-enforced). Next: cave-only arm x3 plus a stock base-rate arm x6-8 with the identical poll window. The diagnostic guards are zig/musl builds (`-DMLV2_DIAG_RESTORE` = `10bcee64...`, `-DMLV2_SKIP_POKE` = `d3ab1dbc...`); the shipped gcc guard is untouched. BM-4.2 receipt still open.
  - BM-4.2 cave-only arm ([E9235](docs/evidence/9235-bm42-cave-only-arm.md)): **cave write accompanies, but cannot cause.** Diagnostic guard `MLV2_CAVE_ONLY` (`01a14df7...`) writes only the `0x50c`-byte shim cave (`CAVE_ONLY shim=07dbc800..07dbcd0c hooks=stock rects=stock`, `changed=1`, post-check `hooks=stock shim=shim`). 3/6 settle-24 captures fault in class (`UTIMER3` 13.49 after a 819,200 B JPEG; `nfc_rsrc_event_` 36.44/36.47, both with watchdog reboots); c1/c3/c5 clean. The cave is unreachable: the firmware `libtestcmd.so` executable segment ends at `vaddr 0x203c`, the file at `0x2790`, and `SHIM_ADDR` is offset `0x2800` - zero-fill past both, next segment at `0xa03c` - so no library instruction or data reference targets the region; only the guard's own hook jumps branch there. Cave-only 3/6 vs stock 1/4 p=0.57 and vs zero-write 1/3 p=1.0: no separation. Surviving hypothesis: the guard's freeze/resume + `ptrace` activity against a non-zero stock base rate (E9228's stock run faulted at 18.56 s). Next after E9236: the per-signature workflow probe showed nfc faults at a fixed ~36 s guest regardless of shutter/eject, so the arms at n>=10 were superseded. The QEMU `2c` receipt stays open.
  - BM-4.2 per-signature workflow probe ([E9236](docs/evidence/9236-bm42-per-signature-workflow-probe.md)): **workflow exonerated for the nfc class.** 4 arms x 3 runs, guard-only install: baseline 1/3 `nfc_rsrc_event_`, shutter-skipped 0/3, eject-skipped (50 s window) 3/3, both-skipped 1/3; `UTIMER*` 0/12 so the capture-write half is untested. All five faults share one site (`nfc_event.c:319`, PC `0x60111104`, LR `0x6012bfe8`) and land in a 0.27 s band (`36.138`-`36.407` guest) whatever the shutter, window length or eject, i.e. a ~36 s guest-time check, not a workflow step. Fix surface: the MLV2 guard install/transient against the guest's ~36 s NFC check (E9234 arm F faulted the same class with zero writes); the QM-4 capture and eject paths are not where the fix lives. Boot- vs install-anchored stays collinear. Next: stock x6 at the same 50 s window; install-time shift; a capture/encode that finishes before ~36 s guest (A1 wrote a JPEG at 11.78 s and only faulted at 36.14). The QEMU `2c` receipt stays open.
  - BM-4.2 timed QM-4 attempt ([E9237](docs/evidence/9237-bm42-timed-qm4-attempt-deadline-blocked.md)): **superseded by E9238** - the shutters (8.3-14.6 s) were before the mod-enabled capture-valid ~19-21 s, so the null result is a timing artifact, not a pre-encode block. Nine captures of the full auto-on mod (`e0b8d481...`; `core_load 7f740492`, `mod_on 1e7e0000`, `fp_on`) produced `found 0` JPEGs and logs stopping at `fp_on cfg=0000` - no `fp_ws_enter`, no `fp_stage`, no `fp_jpg` - so the encode never began and the 32-batch/pass deadline question is untested. Readiness: bounded frame gate ~2 s vs `wait_model_repair()` ~17-19 s; shutters `8.3-9.4` s (t) and `13.4-14.6` s (u) guest, the latter later than the stock/loader capture-valid `11.7-12.7` s, so too-early is excluded; u-runs fault `nfc_rsrc_event_` at 34.45/36.17/36.26 (E9236 deadline). No pass-count knob exists (fixed `t < 3` ladder `{96|85|92, 78, 65}` around `FP_BATCH_MCUS=8`, 250 MCU rows = 32 batches/pass, ~11/21/32 s for 1/2/3 passes). Next: capture with the mod off then enable it in the same boot, and read the three hook sites with the menu closed. QM-4 receipt still open.
  - BM-4.2 hook-dispatch discriminator ([E9238](docs/evidence/9238-bm42-hook-dispatch-discriminator.md)): **hook hypothesis resolved (negative).** `enconly` (`d263c28e...`, flags `0x2C`, one hook at `0x079DFE1C`, `fp_es_enter` marker) captures at a 19.02 s shutter (`DSC00001.JPG` `819,200 B` `c60bc541...`) and faults only at 36.44, with `fp_es_enter` never firing — the EncodeStill patch does not break the capture and EncodeStill is not on that path. The capture-valid shutter in **mod-enabled** boots is ~19-22 s guest (13.25-14.03 runs captured nothing), not the stock/loader 11.16-12.7 s; that timing error explains E9237's nine attempts, cp22 arm C and E9228's full runs. `wsfull` (full source, WS hook only, `8a05c5aa...`) writes a JPEG at 20.82 s but never logs `fp_jpg` and faults at 34.90 (q2: 21.97 / 31.12, no JPEG). Full-source builds emit no `fp_ws_enter`/`fp_stage` markers, so earlier "never dispatches" readings rest on markers the source never produces. Remaining blocker: the ~36 s deadline leaves 15-17 s against an 11 s one-pass / 21 s two-pass encode. Next: instrument the full handler with stage markers and target a single pass. QM-4 receipt still open.
  - BM-4.2 single-pass endgame ([E9239](docs/evidence/9239-bm42-single-pass-endgame.md)): **the pass cap removes the encode.** `FP_SINGLE_PASS` (`#ifdef`, ladder `t < 1`) built as `e0084e71...` (flags `0x2C`, 2 hooks, structural verify; Unicorn unavailable - no `unicorn` module here). 4 timed captures: p3 dispatched (`fp_ws_enter`+`after_process`) at 20.45 s but logged `fp_skip ovfl 0009782d:00378000` and faulted at 35.43; p1 faulted at the shutter instant (20.007), p2/p4 dispatched nothing. No `fp_jpg`, no JPEG, no reopen - **QM-4 still open**. The two-pass ladder is what makes the output fit, so the fix is a lower first-try quality (`FP_BASE_Q=78`), a smaller frame, or the `nfc_event.c:319` root-cause. The E9235 stale phrase is corrected in this file.
  - BM-4.2 quality-78 first try ([E9240](docs/evidence/9240-bm42-quality-78-first-try.md)): **overflow skip fixed, return not.** `FP_BASE_Q=78` + `FP_SINGLE_PASS` (`3c16bc0e...`, flags `0x2C`, 2 hooks) dispatches 3/3 at 19.04/19.34/21.38 s with no `fp_skip ovfl`, but `after_process` never appears and no `fp_jpg`/JPEG exists (r3 fault 34.90). Unicorn: 5 pipeline checks PASS, diag-probe assertion fails on the marker source. QM-4 still open; next is per-batch logging (slow vs blocked), then the frame-size lever or the `nfc_event.c:319` root-cause.
  - BM-4.2 batch-rate measurement ([E9241](docs/evidence/9241-bm42-batch-rate-measurement.md)): **~6.4 s short (63 batches ≈ 20.8 s).** With `FP_BATCH_LOG` (`a0b0bac3...`, flags `0x2C`, 2 hooks; Unicorn 5 checks PASS) b3 dispatched at 21.56 s and logged 41 batches at ~3.0/s before the 35.11 fault over a `rows=01f4` (mcus_y=500) 63-batch pass: ~20.8 s against 14.4 s of budget. b1/b2 dispatched nothing (36.29/36.28), bringing the no-entry rate to 6/12 runs (50 %) - a second failure mode. QM-4 open; next: frame size (12M = 354 rows -> 45 batches ~ 15 s, needs the menu row-order pass) or a ~4 s later deadline, plus one arm on dispatch reliability.
  - BM-4.2 image-size menu discovery ([E9242](docs/evidence/9242-bm42-image-size-menu-discovery.md)): **row order found, lever unproven.** MENU opens the File Format list directly (screendumps), so `down` moves inside it - why the blind `MENU->down x2->center` failed. Page values read File Format=JPEG, a quality row, Image Size=**4M**, Aspect=3:2, but the encode reports `rows=01f4` (mcus_y=500 = 4000 px, 24M), so the setting may not govern the WBI capture. A corrected attempt (`down` before `center`) aborted at `wait_ui`. Next: read the Image Size list, set 12M, check `fp_pass rows=`; the 12M projection is 354 rows / 45 batches / ~15 s with a ~2 s margin.
  - **CP-15 (E9226 addendum, host-only, no QEMU run):** the enablement gap is the missing `SMOD_V2_FLAG_AUTO_ON`: both FilmPost builds carry flags `0x24` (`RELOC|SUBMENU`) and `core.c:583-586` switches a newly discovered v2 mod ON only for `flags & 8` (ACTION clear), so the next step is the Mods-page toggle or a `tools.research.pack_mod_v2 --auto-on` rebuild, then the `2c` receipt.
  - A **diagnostic/probe-control** variant exists for the `norandmaps` boot: target `ilce_6400_8257_qemu` in `build_wsl.sh` (plus `TARGET_A6400_8257_QEMU` resume words in `film_post_trampoline.S` and the harness entry), built with the macOS clang@22/lld@22 route (`artifacts/tests/qemu-cp15/build_filmpost_macos.sh`) as `artifacts/tests/qemu-cp15/FilmPost_ilce6400_8257_qemu.mod` (`37,268 B`, SHA-256 `2f50fe86…c1c2`, hooks `0x0759BE9A`/`0x0759BE1C`, RLC1 words `0x0759BEA7`/`0x0759BE29`). It is the right prologue/trace control for that boot and **not** the enablement fix: its RLC1 reference stays `0x07144000`, so a load would slide its words by `−0x444000`. Unicorn `ALL CHECKS PASSED` for `ilce_6400_8257_qemu`, `ilce_6400` (committed mod `f84513f7…1a16`) and `ilce_6400_8257` (`cca86ce5…4483`), and `TestUpdaterLibmprPrologues` is `4/4 OK`.
  - Add `--target ilce_6400_8257` to `mods/film_sims/film_post_mod/build_wsl.sh` (alongside `fuji_grain[4]` + `SMNU cfg[4]`), add Unicorn relocation/prologue tests in `test_mod_v2_unicorn.py`, and run live in QEMU `2c` (`QM-4`).
- [ ] **`BM-4.3` Locate & verify `MprIf::WriteStill` / `EncodeStill` on `a6100` (`M6`):**
  - Extract VAs + 12-byte prologues from `a6100` `libmpr.so` for `M6`.

### Verification Criteria
- `test_mod_v2_unicorn.py` passes for `ilce_6400_8257` (`RLC1` + prologue check) and QEMU `2c` writes `fp_jpg` log + modified `DSC00001.JPG` (`total_mmap <= 3.5–4.5 MiB`).

---

## `BM-5` [LOW / MOSTLY UNBLOCKED — Post-M3 Merge `D1`]: Live Photo-vs-Movie Mode Signal

### Why It Blocks (Post-M3 Only — Non-Blocking for `M0`–`M5`)
- `D1` ships two mods (`FilmSimulations.mod` + `MovieFilmSims.mod`) first, then merges them into one mode-aware mod once a reliable `Photo vs Movie + Picture Profile` signal is mapped across targets.

### Already Mapped (`14eada64`, `8.2.5.7`)
- `PP_Mode` (`u32` @ `PA 0x04407dd8`), `PP_ColorMode` (`u32` @ `PA 0x04407ddc`), `PP_GammaType` (`u8` @ `PA 0x04407dfd`), `SET_COLOR_MODE` (`PA 0x04408274`), `SET_MOVIE_COLOR_SPACE` (`PA 0x04408280`), `SET_STILL_COLOR_SPACE` (`PA 0x04408284`).

### Todo Checklist
- [ ] **`BM-5.1` Record `8.2.5.7` `PP_*`/`ColorMode` PAs into `a6400_8257.toml` and map `8.2.6.0` & `ilce_6400a` equivalents.**
    - Partial (E0792/E9214): the 8.2.5.7 `PP_*`/ColorMode PAs are already recorded in `profiles/a6400_8257.toml` (`pp_mode_pa`…`set_still_color_space_pa`); the `8.2.6.0` and `ilce_6400a` equivalents are not mapped.
- [ ] **`BM-5.2` Locate the live `Photo vs Movie` active shooting-mode RAM word in `av-cam.bin`:**
  - Inspect `S2A_mode_sequencer.json` and `mode-activity.tsv`, then verify transitions in QEMU.
- [ ] **`BM-5.3` Verify race-free switching against `E0555` firmware table reloads before merging Photo + Movie mods.**

---

## `BM-6` [MEDIUM — `M6` Multi-Body]: Multi-Body Target Port Matrix

### Why It Blocks
- Non-`ILCE-6400` targets either have incomplete profiles (`ilce_6400a`, `a6100`) or zero ISP/hook mappings (`a7c`, `zv-e10`, `rx100m7`). Non-`IMX284` sensors cannot reuse `a6400` `A0/A1/B2` stock matrices (`Dossier 05 A6`).

### Todo Checklist
- [ ] **`BM-6.1` `ilce_6400a` (`1.01`):**
  - Map Photo `EC`/`FC`/`A0`/`A1`/`B2` PAs, `libObj.so` `EventManager::push`, `OSD_A/B` PAs, and `BM-2` H01 addresses; populate `ilce_6400a.toml` (`addresses_known = true`, merging existing Movie PAs `GAMMA=0x03e560c4`, `COLOR=0x0444fdc8`, `CC_TUNING=0x0444ed96`, `REFADR0=0x044b191b`, and `WriteStill=0x07e3fbe6`).
- [ ] **`BM-6.2` `a6100` (`1.00`):**
  - Locate `color_mode_va` (currently `0`), verify actual `a6100` `libObj.so` `EventManager::push` VA (fix `mods/film_sims/studio_core.py:64-65` copied from `a6400`), map `WriteStill` + Movie PAs, supply real `a6100` `av-cam.bin` capture (`E0682`/`E0683`), and track physical `PP_UNLOCK` (`E9101` C16) gate.
- [ ] **`BM-6.3` `ilce_7c` & `rx100m7`:**
  - Map full ISP tables (`EC/FC/A0/A1/B2/RefAdr0/Rec31/B8`), `EventManager::push`, `WriteStill`, `OSD_A/B`, `BM-2` H01 guard, and per-sensor stock + DCP matrices.
- [ ] **`BM-6.4` `zv-e10`:**
  - Port `MLV2`, expand `zve10-function-names.tsv` (`bc6cba98...`) from 6 DFE leaves to ISP/CC/MPR/Obj targets, and build per-sensor stock profile.

---

## `BM-7` [CRITICAL — `M4, M5, M6`]: Four Concrete Bugs in `mods/film_sims/live_picker/film_sim_live_template.c`

### Why It Blocks
- Direct inspection of `film_sim_live_template.c` uncovered 4 safety and functional bugs (independent of `BM-1`..`BM-6`) that can warm-reboot a camera (`E0647`), leave looks unapplied in Live View, corrupt `CC_TUNING_PA` stock, or leave the picker armed across mode/power transitions.

### Todo Checklist
- [x] **`BM-7.1` Add PA bounds check, `ORIL` header preflight, & `n_presets` guard (`L163-166, L223-237, L353`):**
  - Done (E0792): `pa_in_range()` bounds (`PA_MIN..PA_MAX`), mandatory `ORIL` preflight with an `oril_skip` path for older payloads, and the `n_presets` guard in `live_life`/`apply_preset`/`draw_banner`; cases `test_pa_zero_fails_closed`, `test_out_of_range_pa_fails_closed`, `test_wrong_oril_header_fails_closed`, `test_n_presets_is_guarded`, `test_end_out_of_range_fails_closed`.
  - Enforce `if (pa < 0x035C6000u || pa >= 0x05000000u) return;` in `write_table()` and `write_refadr_bytes()` (prevents `PA == 0` -> `mmap2` of physical page `0` -> `E0647` warm reboot).
  - Add mandatory `ORIL` header check (`PA 0x035C6000 + 0xB8/0xBC == LP->oril_b8 / LP->oril_bc`); abort fail-closed on mismatch.
  - Guard `if (LP->n_presets < 2u || LP->n_presets > LIVE_MAX_SLOTS) return;` in `live_life()`, `apply_preset()`, and `draw_banner()` (prevents `LP->n_presets - 1u` unsigned underflow).
- [ ] **`BM-7.2` Verify Live-View CC recompute without MENU exit (`E0505:1551`, `E0555:60-64`, `L386-401`):**
  - Test in QEMU (`STILL_CAPTURE=1` + QMP `pmemsave` of `CC+8` / `0x6446e152` / eSRAM `0xFE100000`) whether Photo `Standard` Live View consumes updated `EC/FC/A0/A1/B2/RefAdr[0]` immediately on Left/Right cycling *after* MENU closes.
  - If Sony caches `A0/A1/B2` until MENU exit or recompute, locate and invoke the minimal CC recompute trigger from `live_event_push` / `apply_preset()`.
- [ ] **`BM-7.3` Verify & save/restore live stock `CC_TUNING_PA` instead of hardcoding `0xFFFF` (`L198-208`):**
  - [x] Inspect live `CC_TUNING_PA` (`u16` at `0x0444a19e` / `0x0442d8c2`) in the boot's default stills standby in QEMU.
  - [x] Save the original live `u16` into `live_state` on `live_on` (or store verified `cc_tuning_stock` in `live_payload`) and restore that exact value on `Stock (Off)` / disarm instead of blindly writing `0xFFFF`.
    - Implemented: `read_cc_tuning()` captures the live word on the first arm since the last mod load (a mod toggle off/on with a look applied would capture the look's word; a payload-carried verified stock word is the later fix) (`live_state.cc_stock` / `cc_stock_valid`), `apply_preset()` restores it on Stock; an unread word logs `cc_stock_unread` and keeps the legacy `0xFFFF`.
    - Value receipt (E9214): the live photo CC_TUNING word is 0xFFFF in the boot's default stills standby, so the legacy fallback equals stock there; the capture-once mechanism still guards every other state.
    - Tests: `test_stock_restores_the_live_cc_word`, `test_unread_cc_falls_back_to_the_legacy_bypass`, `test_cc_capture_at_a_page_straddle_fails_closed`, `test_rearm_keeps_the_first_cc_capture` (four cases, part of the 16/16 Unicorn run in E9225).
    - Done: the same restore is now wired into the power-off path (`BM-7.4`, E9225); the ordering against the backup flush stays open (`BM-2.2`).
- [ ] **`BM-7.4` Disarm cleanly on Playback, Mode Dial, & Power-Off (`L365-418`):**
  - [x] Power-Off (`E9224`, implemented in E9225): the lever-exclusive `EventManager::push` id `0x15010012` (no release id — the lever latches) is `KEY_POWER_OFF`. While armed the handler clears `s->armed`, clears the OSD banner, runs the `BM-7.3` stock restore through `apply_preset(0)`, logs `power_off_disarm`, and still forwards the event to `live_original_event_push`. The restore is defensive: E9224's lever window fired no Unit `0x30001` flush, so the power-off -> flush ordering (`BM-2.2`) is still open.
  - [ ] Playback and Mode Dial turn: their `EventManager::push` ids remain unmapped (no disarm handler yet; the picker stays armed and keeps its banner across those transitions).
- [ ] **`BM-7.5` Add ARMv7 Thumb-2 Unicorn regression suite:**
  - Cover `PA == 0` fail-closed, wrong `ORIL` fail-closed, `n_presets == 0`, 4 KiB-straddling `write_table()`, `CC_TUNING_PA` stock save/restore, and Playback/Mode/Power-Off disarm.
  - Partial: the nine original cases, the `CC_TUNING_PA` save/restore pair, the straddle and re-arm cases, and the two power-off disarm cases pass (`Ran 16 tests ... OK`, E0792/E9214/E9225); Playback/Mode-Dial disarm cases stay blocked on the remaining `BM-7.4` ids (E9215 dead end, CP-8 anchor correction in E9216).

### Verification Criteria
- All `BM-7.5` Unicorn tests pass + QEMU `pmemsave` proves Photo `Standard` Live-View tables update cleanly on Left/Right cycling without MENU re-entry.