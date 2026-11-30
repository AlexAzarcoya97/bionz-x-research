# Architectural decisions (BM blockers workstream)

- **D-001 (`2026-11-29T09:23Z`, `[USER]`).** Orchestration roles are strictly separated: `orchestrator` plans, persists `.opencode/plan-state.json`, and delegates; `implementer` edits and tests; `reviewer` checks diffs read-only (`verdict: pass`); `auditor` verifies plan adherence, provenance, and blocking claims (`verdict: PASS`) proactively at phase gates, every 3 checkpoints, before any `BLOCKED` claim, and on mid-flight plan/HEAD mutations.
- **D-002 (`2026-11-29T09:23Z`, `[USER]` / `[TOOL]`).** Only `orchestrator` is bound to `opencode-go/glm-5.3-flash`; `build`, `plan`, and `implementer`/`reviewer`/`auditor` default to `opencode-go/deepseek-v4.1-flash`, with `build`/`plan` denied orchestration subagent calls in `~/.config/opencode/opencode.jsonc`.
- **D-004 (`2026-11-29T09:25Z`, `[TOOL]`).** `provenance-model` plugin in `~/.config/opencode/opencode.jsonc` covers `["implementer", "reviewer", "auditor"]` so every subagent report carries a harness-resolved `provenance:` line.
- **2026-11-29 (BM-4.1, CP-2).** The retail 8.2.5.7 `libmpr.so` (`40a86215…`) carries the identical
  `MprIf::WriteStill` / `MprIf::EncodeStill` Thumb prologues as the captured 8.2.6.0 library, at file
  offsets `0x89BE9A` / `0x89BE1C` (`llvm-readelf` symtab: `st_value` `0x89BE9B` / `0x89BE1D` with the
  Thumb bit). Under the reference layout base `0x07144000` pinned by `E0756`/`E0757`, that yields hook
  VAs `0x079DFE9A` / `0x079DFE1C` — exactly the existing `ilce_6400` pair (`0x079D0A1A` / `0x079D099C`)
  shifted by `+0xF480`. The `+0xF480` figure from `BM_BLOCKERS_TODO.md` is therefore not applied blind:
  it is anchored to the documented base and to a unique byte occurrence per pattern in the updater image.
  The two hooks keep their `0x7E` spacing in every build.
- **2026-11-29 (BM-7.3, CP-1).** Stock `CC_TUNING_PA` restoration captures the live `u16` once, on the
  first arm since boot (`live_state.cc_stock` / `cc_stock_valid`); re-arms keep the first capture so a
  look that is still applied cannot be saved as stock. An unread word logs `cc_stock_unread` and keeps
  the legacy `0xFFFF` restore instead of failing the whole arm.
- **Carried over from the E0792 commits (not changed here).** The 8.2.6.0 default branch of
  `mods/arri_isp/arrivederci/arrivederci.c` still carries the 8.2.5.7 `CC_TUNING_PA`/`REFADR0_PA` words.
  Substituting the 8.2.6.0 values (`0x0444a19e` / `0x044acd27`) is deliberately deferred until a live
  read (`BM-7.3` QEMU check) confirms which pair the running build uses; do not substitute them without
  that receipt.
- **macOS build policy.** `FilmPost.mod` builds only under the WSL `arm-linux-gnueabi-gcc` toolchain.
  The macOS clang/LLD route used for the Live Picker skeleton is not usable here: `film_post_mod.c`
  pulls in `film_post_luts.h` → `fp_jpeg.h`, whose `FP_NO_LOOP_DIST` uses the GCC-only
  `__attribute__((optimize(...)))`, which errors under `-Werror`. No cross-GCC or Docker is present on
  this host, so the `ilce_6400_8257` build (CP-4) must run in WSL.
