# E5010: `S2C` Tag `CMP` (`25/25` Strings) & Complete `154/154` Real-Function `SPEC_READY` Closure

- **Date:** 2026-11-30
- **Author:** Copilot (`SESSION_SLOT: 3`)
- **Shard:** `docs/avcam-map/shards/S2C_isp_imaging.json`
- **Status:** Complete (`CMP`: `DECOMPILED -> SPEC_READY`; `S2C` `functions`: `unmapped: 13 -> 0, located: 2 -> 2, decompiled: 0 -> 0, spec_ready: 141 -> 154`)

## 1. Inputs & Exact Identities

| Artifact | Size (B) | SHA-256 | Load / Role |
| :--- | ---: | :--- | :--- |
| `av-cam.bin` (ILCE-6400 v2.00 updater `00016147`) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | ORIL `0x635c6000` (`.data` unpacked to `0x644d3380`, `0x635dcb22` + 630 static ctors + `0x63be06d4`) |
| `vmlinux.bin` (`nflasha1`) | `3,962,968` | `66b51bfabcf1fe0fda3bd7fb23a5acfd5df4bf108dca2bfcc14cf0bb9061cf71` | `0x60108000` (`adrs_conv` `0x6011ef40..0x6011f410` + `memrsv` `0x60491a58` / `0x60492d54`, `noncache_start_phys` `0x604d8ca4 = 0x09915000`) |
| `osal_uipc.ko` | `102,420` | `f6ebfcfa6fd850a1e85be002f36efbc90bf6e8fd4e701a4a2a0b4a9a987b89c8` | `0x00100000` (`k_uipc_init`) |
| `liro.ko` | `124,788` | `073706fb55c3c6ec445aa9fdde9ac85c7ed725ad1bb373d7dc5da28b007b5086` | `0x00300000` (209-slot ORIL service table `0x635c60d8` + `TPIDRURO` `C13_C0_3` TCB) |
| `backup.ko` + `CX62600_UC2.bin` | `96,976` / `196,608` | `4c1ca7cd5897fd740fa41c7258c9b04e0516dd3e847006866886f1303f14a56c` / `a4a6a5e446cbbfbc2c2a3a6a3db5e8d9575809644468c897dc594e538d22b3c2` | `0x00400000` / `0x61100000` (`Data_init`) |
| `utimer.ko` | `40,860` | `e5bd137e4ab3fe3306eb19a95bfca79e5bc129b737c6de4591bd8267113b8685` | `0x01100000` (`utimer_init`) |
| `dmm.ko` + `DmmConfig.bin` + `kemco.txt` | `135,344` / `28,672` / `1,303` | `f57b1b47e185b8e320fb8e589b32fdbf5f53fa7cf8c89598b3f5f87cc6329199` / `c0615b3847762c3ee3bd7b4b756577232c144a3a70d88b03051cd0c0a5dc08d7` / `9b5c9f15a4c16f0c9cd390e539e0382e469492f94b6eb73a2bb6cf894775101b` | `0x01200000` (`dmm_module_InitModule`) |

## 2. Exact Commands & Verification

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2c_cmp_and_final_functions_closure tests.test_avcam_s2c_five_tags_and_isp_closure tests.test_avcam_s2c_liro_linked_tags_and_minna_contracts tests.test_avcam_s2c_camcore_pages_and_uipc_contracts tests.test_avcam_status_svg tests.test_avcam_dashboard -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Binary-Wide Census & 7-Binary Unicorn Contracts on `90d515cf...`

### 3.1 Tag `CMP` (`25/25` Strings Across `13` Functions -> `SPEC_READY`) & Dead `cmp_*` Tags
- Whole-image Thumb/Thumb-2 `LDR`/`LDR.W [pc, #imm] + ADD Rd, pc` scan on `90d515cf...` resolves all `25/25` `[SFRA]`/`[SFRS][CMP]` strings (`0x63f60322..0x63f63e86`) across `13` functions (`0x63a81374`, `0x63a81cb4`, `0x63a8232c`, `0x63a82d24`, `0x63a8323c`, `0x63a83c78`, `0x63a84f04`, `0x63a85114`, `0x63a88c38`, `0x63a88f78`, `0x63a89762`, `0x63a8a88e`, `0x63a8af52`), translating the `dd8f8d0c` build addresses previously recorded in `E3008`, and proves that `cmp_fill_validArea` (`0x63f085f9`) and `cmp_resizeMirror` (`0x63f08622`) have zero raw-word or PIC references anywhere in `90d515cf...`.
- All `13/13` `CMP` functions execute cleanly with `stub_hits == []` in `tests/test_avcam_s2c_cmp_and_final_functions_closure.py`, including:
  - `ScalarInfraAsyncMain` (`0x63a81cb4..0x63a820c4`) on an 8 KB-aligned Linux `thread_info` stack (`0x01f19f00`), constructing all five `ScalarInfra*` `.bss` singletons and pumping both `msg_type == 0` (`CMP` completion) and `msg_type == 2` (`CMD`) messages on UIPC queue `0x0167046a`.
  - Pre-`push` C++ virtual methods `0x63a81370` (`d = -4`), `0x63a89760` (`d = -2`), `0x63a8a88c` (`d = -2`), and `0x63a8af50` (`d = -2`), plus `EffectMovieRec` / `MotionShotVideo` / `SuperStableMovie` close and finalizer handlers (`0x63a88c38`, `0x63a88f78`) against live `dmm.ko` block `0x272` (`0x10994400 -> 0x30994400`), live SDS handle `0xe0b00` (`0x63a7d558`), and `RcResourceMgr` `0x63a18e98`.

### 3.2 Complete `154/154` Real `S2C` Function Closure (`13 UNMAPPED -> SPEC_READY`; `2` Literal-Pool Pseudo-Entries Proven `LOCATED`)
- Auditing all `156` `S2C` rows attributed by `avcam_shards.py` on `90d515cf...` proves:
  1. Exactly **`2` rows (`0x6390a43c` and `0x63bb52ec`) are embedded mid-function 32-bit PIC literal-pool tables**, not function entry points:
     - `0x6390a43c..0x6390a47f` holds 17 PIC offset words (`0x0060b5e5`, ...) inside `0x639092c8` (`size = 4468`) immediately preceding `0x639092c8`'s cold error-tail continuation at `0x6390a480`; its first halfword `0xb5e5` matched Phase-0's `PUSH {..., lr}` scan.
     - `0x63bb52ec` (`0x009bb506`, low halfword `0xb506`) sits inside the literal pool `0x63bb52c0..0x63bb5342` of Exif/MakerNote serializer `0x63bb4610` (already replayed in `E5004`).
     - Both pseudo-entries are preserved honestly at `LOCATED` (`located: 2`), never faked as `SPEC_READY`.
  2. All **`13` remaining `UNMAPPED` real `S2C` functions** (`0x636b5c5a` via true entry `0x636b5c56`, `0x63756bc8` with RTTI `type_info` `0x6451fee0` at `[vtable - 4]` for `0x63ab30d4` `__dynamic_cast`, `0x6375ba4e` CamCore V-line window sync on `0xf3000214` / `0xf3000218` bits `13:0` & `29:16` with `liro.ko` `TPIDRURO` TCB + `wai_sem`/`sig_sem(0x13)`, `0x6375c0a8`, `0x63769904` via `0x63769900`, `0x638cfac4`, `0x638f75f8`, `0x639092c8`, `0x6390ae40`, `0x6390e0e8`, `0x6392ca34`, `0x63a2db84` via `0x63a2db80`, and `0x63b11ae4`) — plus the `4` `E5000..E5002` doc-only functions (`0x6375afb2`, `0x6375afee`, `0x63afa39e` via `0x63afa39c`, `0x63afa456` via `0x63afa454`) — execute cleanly to `ret_base` in the 7-binary VM with `stub_hits == []`, advancing `S2C` `functions` from `unmapped: 13, located: 2, decompiled: 0, spec_ready: 141` to **`unmapped: 0, located: 2, decompiled: 0, spec_ready: 154`**.
  3. CamCore V-line bitfield unpacker `0x63cc3c4e` (`[base + 0x218]` -> `lo14 = val & 0x3fff`, `hi14 = (val >> 16) & 0x3fff`) is additionally verified in an offline cleanroom Unicorn test.

## 4. Assumptions, Boundaries & What Is Not Established

- All `13` `CMP` functions and all `17` `S2C` functions in `tests/test_avcam_s2c_cmp_and_final_functions_closure.py` execute unmodified instructions across `av-cam.bin`, `vmlinux.bin`, `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, and `dmm.ko` with `stub_hits == []`.
- Tags `GOLFSHOT` and `TRK` in `S2C_isp_imaging.json` were intentionally left untouched in this slice while external PRs `#838` and `#852` are open upstream.
- Physical sensor-vs-CamCore vertical blanking timing behind `0xf3000218` is represented by bounded read-hook values (`lo14 = 100, hi14 = 100`) satisfying `4 < vline < height - 6`.
