# E0860 - viewUnified2.so V2F (BT Remote / Network) and V2A (Panel / Aspect / Display) semantic disassembly audit

Date: 2026-12-07. Offline static Capstone Thumb-2 disassembly audit of the packaged ILCE-6400 2.00 updater (`viewUnified2.so`). No camera, USB, emulator, or network access; no firmware code was executed.

## Scope and shard status

This audit targets the `V2F` (Network, Bluetooth Remote, USB/HDMI & External UI, 72 functions/exports, `66.49 %` maturity) and `V2A` (Panel display patterns, 3:2/16:9 aspect & ShootingInfo, 181 functions/exports, `68.39 %` maturity) shards in `docs/viewunified2-map/shards/`.

- **Shard state check:** Prior batch work (`E9401:viewunified2`, `E9319:viewunified2`, `E9400`) already promoted all `UNMAPPED` and `LOCATED` items in both shards: `V2F` holds `62 DECOMPILED + 10 SPEC_READY` exports/functions, `3 SPEC_READY` imports, `1 SPEC_READY` tag (`0 UNMAPPED`, `0 LOCATED`); `V2A` holds `145 DECOMPILED + 36 SPEC_READY` exports/functions, `2 SPEC_READY` imports, `2 SPEC_READY` tags, `1 SPEC_READY` ABI item (`0 UNMAPPED`, `0 LOCATED`).
- **No inflation above `DECOMPILED`:** Because static disassembly cannot promote items above `DECOMPILED`, `0` shard items are promoted by this record. Overall `viewunified2` maturity remains **`85.31 %`** (`viewunified2_dashboard --check` exits 0).
- **Semantic gap closed:** `E9401:viewunified2` batch-decoded all exports without documenting per-function semantics. This record documents the exact instruction-level contracts for all **10** non-layout `DECOMPILED` exports in `V2F` and **8** key panel/display/aspect `DECOMPILED` exports in `V2A` (18 functions total).

## Inputs and tools

| Input / Output | Value |
| --- | --- |
| `nflasha15_unpacked/lib/viewUnified2.so` (updater 2.00, `0700_part_image`) | `11,530,552` B, SHA-256 `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2` |
| Tooling | Python 3.15 (`venv/bin/python`), Capstone (`CS_ARCH_ARM | CS_MODE_THUMB`), `pyelftools` |
| Structured receipt | `/Users/taylptrsn/bionz-x-research/artifacts/tests/viewunified2-v2f-v2a-2026-12-07/receipt.json` (18 functions, `2,433` `.rel.plt` entries, `3,391` PLT/veneer addresses) |

## V2F: All 10 non-layout `DECOMPILED` exports

| Symbol | Entry | Size | Contract (observed from Thumb-2 stream) |
| --- | --- | ---: | --- |
| `CmnViewNetworkStatusViewer::setStatus(int, int)` | `0x002d5ade` | 42 B | Calls `0x2d5a80()`; if non-null, calls `0x2d5ab4(obj, arg0, arg1)` and tail-branches to `0x2d5ac0(obj, 1)`. |
| `CmnViewBTRemoteCtrlUtil::isBTRemoteCtrlOn()` | `0x003ecd80` | 92 B | Queries `CmnViewModelIfWrapper::getModelInfo("model/REMOTE_ASYNC", 0xd, &plist, 0)`, reads param `0x115`, returns `(val == 2) ? 1 : 0`. |
| `CmnViewBTRemoteCtrlUtil::isBTRemoteCheckValid()` | `0x003ecddc` | 28 B | Calls `0x338f18()`; if non-zero returns `0`. Calls `0x3ecd50()`; if zero returns `0`; else tail-calls `isBTRemoteCtrlOn()`. |
| `CmnViewBTRemoteCtrlUtil::getIRRemoteControlStatusFromModel()` | `0x003ed364` | 84 B | Queries `CmnViewModelIfWrapper::getModelInfo("@M09C", ...)` via `ParamList`, extracts scalar via `0x158214`/`0x15820c`. |
| `CmnViewBTRemoteCtrlUtil::setRemoteControlStatus(int)` | `0x003ed3b8` | 172 B | Logs via `WriteViewBlogDataHex32x6(0x336623, 0x33662, ...)` and issues two `CmnViewModelIfWrapper::requestModelExecute` calls (`@M09C`, `@M00B`). |
| `CmnViewBTRemoteCtrlUtil::setLocationInfoStatus(int)` | `0x003ed464` | 80 B | Builds a `ParamList` and tail-calls `CmnViewModelIfWrapper::requestModelExecute("@M048", ...)`. |
| `CmnViewBTRemoteCtrlUtil::setBTRemoteCtrlModeStatus(int)` | `0x003ed4b4` | 112 B | Logs via `WriteViewBlogDataHex32x6(0x336623, 0x33662, ...)` and tail-calls `CmnViewModelIfWrapper::requestModelExecute("@M126", ...)`. |
| `CmnViewBTRemoteCtrlUtil::getIRRemoteCtrlStatusFromBkp()` | `0x003ed5b4` | 40 B | Calls `BackupManager::Bkup_Read(0x01071C55, &byte)` (pre-filled `0xFF`) and returns sign-extended `ldrsb.w` (`-1` on error/unset). |
| `CmnViewBTRemoteCtrlUtil::getGPSWirelessModeFromModel()` | `0x003ed6bc` | 80 B | Queries `CmnViewModelIfWrapper::getModelInfo("@M048", ...)` via `ParamList`, extracts scalar via `0x158214`/`0x15820c`. |
| `Check_ACT_IconBluetooth(ux::wgtsys::Widget*)` | `0x00504c70` | 12 B | Tail-branches (`b.w`) to `ACT_IconBluetooth::cast(ux::wgtsys::Widget*)` (PLT `0x153a24`). |

## V2A: Key panel, display, and aspect `DECOMPILED` exports (8 audited)

| Symbol | Entry | Size | Contract (observed from Thumb-2 stream) |
| --- | ---: | ---: | --- |
| `CmnViewModelWrpStlRecImageFormat::getAspectRatioAct()` | `0x002e34bc` | 120 B | Checks `CmnModelAndTreeId::isModeMR()`. If MR, reads `BackupManager::Bkup_Read_Setting_Attr(0, 0x010703B2, &val)` (fallback `4`). Otherwise queries `getModelInfo(..., 0x16, &plist, 0)` param `0x156` (fallback `4`). |
| `CmnViewModelWrpDisplayLineOut::getLineOutType()` | `0x00356608` | 84 B | Queries `CmnViewModelIfWrapper::getModelInfo(..., 6, &plist, 0)` with param `0x12006007`. |
| `CmnViewModelWrpCameraEeStatus::setCameraDispResolutionEEFrameRateNoAdapter(int)` | `0x004029a0` | 260 B | Reads `BackupManager::Bkup_Read` across panel/display keys (`0x01071473..0x01071484`, `0x01070C8A`) and dispatches `requestModelExecute("model/CAMERA", ...)`. |
| `CmnViewModelWrpCameraEeStatus::setCameraDispResolutionEEFrameRateWithAdapter(int)` | `0x00402aa4` | 288 B | Same `Bkup_Read` + `requestModelExecute("model/CAMERA", ...)` flow gated by `0x2aafe0` and `CmnViewModelWrpPowerState::isCameraNotBatteryPowered()`. |
| `CmnViewModelWrpUsbPowerSupplyType::getUsbPowerSupplyType()` | `0x00405f90` | 80 B | Queries `CmnViewModelIfWrapper::getModelInfo("@M084", ...)` via `ParamList`, extracts scalar via `0x158214`/`0x15820c`. |
| `CmnViewModelWrpDisplayOsdArea::osdAreaDisplay()` | `0x0040f4f8` | 132 B | Populates a `ParamList` with three entries (`0x1200600A`, `0x1200600B`, `0x12006010`) and tail-calls `requestModelExecute("@M006", ...)`. |
| `CmnViewModelWrpDisplayOsdArea::osdAreaDisplayAutoReview()` | `0x0040f5d0` | 132 B | Same three `ParamList` entries (`0x1200600A`, `0x1200600B`, `0x12006010`) dispatched to `requestModelExecute("@M006", ...)`. |
| `CmnViewModelWrpCameraFocusCheckExpansion::getOutputType(int*)` | `0x0043afb2` | 114 B | Computes output-type enum `0..5` (matching the 6 groups of the `0x77D090`/`0x785158` 6x9 aspect tables) using `0x19d9e0` (`TARGET_SETS_val+0x86 == 3`), `isPanelAspect16_9()` (PLT `0x1527ec`), and helpers `0x43aee8`/`0x43ade0`/`0x43ad80`; optionally writes `r5` to `*out`. |

## Confirmed / not claimed

- **Confirmed:** Full Thumb-2 instruction decodes, PLT targets, `BackupManager` keys, `ParamList` IDs, and `CmnViewModelWrpCameraFocusCheckExpansion::getOutputType` output-type range `0..5` linking `isPanelAspect16_9()` to the 6-group aspect tables.
- **Not claimed:** Runtime return values, Unicorn replay (`SPEC_READY`), or any shard promotion above `DECOMPILED`.
