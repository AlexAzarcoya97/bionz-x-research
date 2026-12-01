# E5009: Complete Live Closure of `S2D` Tags `IMLENCSTAT`, `RC`, and `SFRS` via 7-Binary Unicorn Replay

- **Date:** 2026-11-30
- **Author:** Copilot (`SESSION_SLOT: 3`)
- **Shard:** `docs/avcam-map/shards/S2D_codecs_raw_aif.json`
- **Status:** Complete (`IMLENCSTAT`, `RC`, `SFRS`: `DECOMPILED -> SPEC_READY`; 100% of live `S2D` items at `SPEC_READY`)

## 1. Inputs & Exact Identities

| Artifact | Size (B) | SHA-256 | Load / Role |
| :--- | ---: | :--- | :--- |
| `av-cam.bin` (ILCE-6400 v2.00 updater `00016147`) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | ORIL `0x635c6000` (`.data` unpacked to `0x644d3380`, `0x635dcb22` + 630 static ctors + `0x63be06d4`) |
| `vmlinux.bin` (`nflasha1`) | `3,962,968` | `66b51bfabcf1fe0fda3bd7fb23a5acfd5df4bf108dca2bfcc14cf0bb9061cf71` | `0x60108000` (`adrs_conv` `0x6011ef40..0x6011f410` + `memrsv` `0x60491a58` / `0x60492d54`, `noncache_start_phys` `0x604d8ca4 = 0x09915000`) |
| `osal_uipc.ko` | `102,420` | `f6ebfcfa6fd850a1e85be002f36efbc90bf6e8fd4e701a4a2a0b4a9a987b89c8` | `0x00100000` (`k_uipc_init`) |
| `liro.ko` | `124,788` | `073706fb55c3c6ec445aa9fdde9ac85c7ed725ad1bb373d7dc5da28b007b5086` | `0x00300000` (209-slot ORIL service table `0x635c60d8`) |
| `backup.ko` + `CX62600_UC2.bin` | `96,976` / `196,608` | `4c1ca7cd5897fd740fa41c7258c9b04e0516dd3e847006866886f1303f14a56c` / `a4a6a5e446cbbfbc2c2a3a6a3db5e8d9575809644468c897dc594e538d22b3c2` | `0x00400000` / `0x61100000` (`Data_init`) |
| `utimer.ko` | `40,860` | `e5bd137e4ab3fe3306eb19a95bfca79e5bc129b737c6de4591bd8267113b8685` | `0x01100000` (`utimer_init`) |
| `dmm.ko` + `DmmConfig.bin` + `kemco.txt` | `135,344` / `28,672` / `1,303` | `f57b1b47e185b8e320fb8e589b32fdbf5f53fa7cf8c89598b3f5f87cc6329199` / `c0615b3847762c3ee3bd7b4b756577232c144a3a70d88b03051cd0c0a5dc08d7` / `9b5c9f15a4c16f0c9cd390e539e0382e469492f94b6eb73a2bb6cf894775101b` | `0x01200000` (`dmm_module_InitModule`) |

## 2. Exact Commands & Verification

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2d_imlencstat_rc_sfrs_closure tests.test_avcam_s2d_sfr_sfra_and_full_functions_closure tests.test_avcam_s2d_seven_binary_tags_and_contracts tests.test_avcam_s2d_mmio_tags_and_contracts tests.test_avcam_status_svg tests.test_avcam_dashboard -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Binary-Wide 16/32-Bit PIC Census & 7-Binary Contracts on `90d515cf...`

### 3.1 Tag `IMLENCSTAT` (`26/26` Strings Across `22` Functions -> `SPEC_READY`)
- Whole-image Thumb/Thumb-2 `LDR`/`LDR.W [pc, #imm] + ADD Rd, pc` scan on `90d515cf...` resolves all `26/26` `[IMLENCSTAT]` strings (`0x63f46ac2..0x63f48d2d`) to `22` functions (`0x639cdcc4..0x639d0e20`), correcting the `dd8f8d0c` build addresses previously recorded in `E1977`.
- All `22/22` functions execute cleanly through `ret_base` with `stub_hits == []` in `tests/test_avcam_s2d_imlencstat_rc_sfrs_closure.py`:
  - Real `ImolaEnc` grandparent constructor `0x639e0ce8(parent_iml, id_ptr)` initializes `iml_obj = parent_iml + 8` (`[iml_obj + 0] = id_ptr`, `[iml_obj + 4] = 0x6438567c`, `[iml_obj + 8] = 0x64370b08` `ImolaEncHandler` `.bss` singleton, `[iml_obj + 0x10]` vtable `0x644feb88`), with active channel `[iml_obj + 0xe970] = iml_ch`, descriptor arrays `[iml_obj + 0x780..+0x788]`, and geometry sub-record `[iml_obj + 0x7f0]` (`+0x1c..+0x22 = 16`).
  - Shared-memory and doorbell completion (`0x639cdcc4` reset stop -> `0x639b58fc -> 0x639d2fd0 -> 0x639d3728 / 0x639d37cc`, and `0x639d092c` `GET_ES`) resolve `[0x644d1a40] + 0x90` (`0x10994400 -> 0x309944c0` -> per-channel PA `0x10995400 -> 0x30995400` via `vmlinux.bin:arch_phys_to_noncache` `0x6011f130`), write `0x80000000` to the Imola doorbell MMIO pointer `[0x644d1a3c] = 0xf3000000`, and observe completion status `1` on `0xf3000020..0xf300002c`.
  - Ring-slot helper `0x63d4e69c` (`ldr r3, [r0, #8]; add.w r0, r0, r3, lsl #3; adds r0, #0xc; bx lr`, exercised by `0x639ce7d0` via `[0x64370b08 + 0x10]`) is additionally verified in an offline cleanroom Unicorn test across `ring_idx in {0, 3, 255}`.

### 3.2 Tag `RC` (`10/12` Live Indexed + `63/65` Live Core `[RC]` Strings Across `146` Functions -> `SPEC_READY`)
- Whole-image PIC + 1-byte raw-word scan on `90d515cf...` resolves `10/12` indexed `RC` strings and `63/65` core NUL-terminated `[RC]` format strings (`0x63f5c43c..0x63f5cf58`) across `146` unique functions (`0x63a048ac..0x63a7e6f0`), including the 6-byte split prologue `0x63a0ac24 -> 0x63a0ac2a` (`ldr r3, [pc, #0x60]; ldr r2, [pc, #0x64]; add r3, pc` before `push {r4, lr}`), and proves that `0x63f5c555` (`rcct_NormalizeStblzVec Error`) and `0x63f5c582` (`rcct_CheckSeamlessParamLR Error`) — as well as `RC_Acquire` string `0x63ee51f2` (`[VEF][RC_Acquire] id:0x%X, Func:0x%X`) — have zero code or data references anywhere in `90d515cf...`.
- All `146/146` functions execute to `ret_base` with `stub_hits == []` against 128 KB-separated 40 KB `RcDriver` workspaces (`0x63a18006` writes up to `this + 0x8ff0`), live `RcResourceMgr` `0x63a18e98` (`[mgr + 0x0c] = rc_node`, `[rc_node + 0x118] = rc_drv_obj`), and original callback `0x63b3c404` on `0x63a0ba70`.

### 3.3 Tag `SFRS` (`209/209` Strings Across `98` Functions -> `SPEC_READY`)
- Whole-image PIC scan on `90d515cf...` resolves all `209/209` `[SFRS]` strings (`0x63f5f6d9..0x63f64c80`) across `98` functions (`0x63a7dc9c..0x63a91638`), including C++ virtual methods with 2-byte (`ldr r3, [r0/r1/r2]`) and 4-byte (`ldr r3, [r1]; mov r0, r1`) pre-`push` prologues (`0x63a7ef28`, `0x63a7ef70`, `0x63a7fc1c`, `0x63a81164`, `0x63a89bbc`, `0x63a8a0ec`, `0x63a8a3ec`, `0x63a8a88c`, `0x63a8af50`, `0x63a8b780`, `0x63a8b9b4`, `0x63a8bb40`, `0x63a8e538`, `0x63a8e60c`, `0x63a8e798`, `0x63a9059c`).
- All `98/98` functions execute to `ret_base` with `stub_hits == []` against live `ScalarInfraAsyncMain` singletons (`0x63a81cb4..0x63a81d12`), `0x63a87f68` / `0x63a8d9d4` (`+0x500` `:uc` PAs `0x10994400`, `+0x818` live SDS handle allocated via `0x63a7d558(0xe0b00, 0x1000, ...)`), `ScalarInfraAudioSequenceSysv` singleton `0x63a866f4` (`+0x8c`, `+0x2f4`), and `RcResourceMgr` `0x63a18e98`, using only original `av-cam.bin` vtable targets (`0x63b3c404`, `0x63d261c0`, `0x63602d46`, and `0x6377815a` `adds r0, #0x80; bx lr` at `+0x104`/`+0x120` so `0x63a7d8b4` / `0x63a8b8cc` never overwrite the object's vtable header).

## 4. Assumptions, Boundaries & What Is Not Established

- All `266` functions across `IMLENCSTAT` (`22`), `RC` (`146`), and `SFRS` (`98`) execute unmodified original instructions across `av-cam.bin`, `vmlinux.bin`, `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, and `dmm.ko` with `stub_hits == []`.
- Physical hardware DMA/interrupt side effects of the Imola encoder block (`0xf3000000`) and RC hardware resizer block (`0xf3068000` / `0xf3069000`) beyond doorbell completion polling and driver parameter serialization are not modeled in this offline replay.
- `RC_Acquire` (`0x63ee51f2`) remains `UNMAPPED` because exhaustive 1-byte raw-word (`+/-64` B) and 16/32-bit Thumb PIC scans across `90d515cf...` confirm zero references; every live item in `S2D_codecs_raw_aif.json` (`3/3` MMIO pages, `16/16` live tags, `95/95` functions) is now `SPEC_READY`.
