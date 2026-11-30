# E0795 — Open Gate `libmpr.so` / `libObj.so` swarm: why the A1 hooks never fired, both user-space geometry gates, and the dead XAVC S import

Date: 2026-11-29
Scope: offline static analysis, cross-build translation and bounded Unicorn execution of the two pinned library builds. No camera, USB, Wi-Fi, SD card, service mode, `/dev/mem` or hardware access of any kind.
Plan: `C:\Users\Administrator\Desktop\opencode_swarm_libmpr_libobj_opengate_plan.md`
Predecessor: `E0757` §5 (OpenGateA1 recorded 16:9 output and both MP4 hooks silent).

## 1. Question

`E0757` proved that OpenGateA1's Mod Loader v2 hooks are clean and reversible, yet
(i) an XAVC S 4K 24p clip and the rear LCD stayed 16:9, (ii) the two hooked
`libmpr.so` functions never logged a `HOOK` line, and (iii) patching 16
`viewUnified2.so` words changed nothing.  This record resolves all three
blockers statically, cross-translates every candidate site into the captured
camera build, and executes the decisive gates in Unicorn.

## 2. Inputs and identities

| Item | Value |
| --- | --- |
| updater `libmpr.so` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so`, `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`, 12,740,352 B |
| captured `libmpr.so` | `artifacts/dumps/a6400-live-lib/libmpr.so`, `bb31351cbd546d88e8ff9bef006db75bd1dabfe3d2f67f359f04155cff9ab8af`, 12,665,872 B |
| updater `libObj.so` | same tree `/libObj.so`, `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, 20,860,436 B |
| captured `libObj.so` | `artifacts/dumps/a6400-live-lib/libObj.so`, `e88b7e0fc61b8c98ac06c1979e6ebdd3fa8a2a49384b3fd5ffc8d06da4174ef1`, 20,862,756 B |
| analysis maps (read-only) | `artifacts/analysis/libmpr-map/libmpr_map.sqlite` `f6bc2b2f…`, `artifacts/analysis/libobj-map/libobj_map.sqlite` `f7614acc…` |
| tooling | `venv` `capstone 5.0.7`, `pyelftools 0.33`, `unicorn 2.1.4` |
| pre-flight receipt | `artifacts/scratch/og-swarm/common/preflight_receipt.json` (`verified: true`) |

All four pins re-hashed and every shard dashboard `--check` green before the
campaign (`libmpr` 11.45 %, `libobj` 12.22 %).

## 3. Observations

### 3.1 Both E0757 hook sites are the wrong functions, and are unreachable (OBSERVED, REFUTED)

The 16 stock bytes match in both builds at function entry (`+0x87072C` /
`+0x8612AC` and `+0x870A74` / `+0x8615F4`), so the E0757 retarget was correct in
form.  The functions are not the `tkhd`/`stsd` dimension writers:

| site | size | literal string | identity |
| --- | ---: | --- | --- |
| `+0x87072C` | 104 B | `"Video Media Handler"` | `mdia/hdlr` handler-name writer (video track) |
| `+0x870A74` | 116 B | `"AVC Coding"` | `avc1` sample-entry compressor-name writer |

Neither writes a width or height.  Both have **zero** direct `bl` callers and
**zero** 32-bit entry pointers anywhere in the loaded image (no vtable, no
function-pointer table).  They are unreachable dead code in this build, so no
recording path could ever have hit them; `E0757`'s "the MP4 hooks never ran"
observation is explained exactly.

### 3.2 `XavcMultiplexFilter` contributes no behaviour (OBSERVED)

* Updater build: three `SHN_UNDEF` functions with `R_ARM_JUMP_SLOT` relocations
  (`.rel.plt` type 22).
* Captured build: `0` UND functions matching `Xavc` — the live library does not
  import the class at all.
* Provider search across every `*.so*` in `nflasha15_unpacked/lib`, plus a byte
  scan of the whole `nflasha15`, `nflasha7` and `nflasha3` trees: the string
  exists only in `libmpr.so` (3 dynsym + 3 dynstr).  No `DT_NEEDED` library
  defines it.
* All 571 PLT stubs were resolved to GOT slots; the three
  `XavcMultiplexFilter` stubs (`+0x191FA0`, `+0x1924DC`, `+0x1932B8`) have
  **0 direct callers**.

So the muxer is not `XavcMultiplexFilter`; the container writing lives in
libmpr's own `mp4lib`/`ff4` modules.

### 3.3 The real track/box writer (OBSERVED)

`+0x8705D4` (344 B) emits the entire `trak → tkhd / edts / elst / mdia / mdhd /
hdlr / minf / dinf / dref / stsd / stbl` node tree; the fourcc constants live in
a reversed-order table at `+0x8706FC..+0x87072C`.  It allocates a 0x2D8-byte node
through `+0x861570` and fills `[+0x00]=8`, `[+0x04]="tkhd"`, `[+0x0C]=0x5C`,
`[+0x10]="stsd"`, `[+0x3C]=0x00010000`, `[+0x4C]=0x00010000`,
`[+0x5C]=0x40000000`, then attaches it via `+0x86C33C` / `+0x8617BA`.  Serializers:
`+0x86FF94` (`mdat`), `+0x86FB68` (`ftyp`+`moov`).  Caller chain:
`+0x8581F0` (`mp4libIf.cpp`) ← `+0x85170C` (no direct caller → function-table
dispatch).

### 3.3A The exact `tkhd` width/height slot (UNICORN_VERIFIED)

Executing `+0x8705D4` in Unicorn with a canary node shows it writes the display
matrix at `+0x3C`/`+0x4C` (`0x00010000`) and `+0x5C` (`0x40000000`) plus
`track_ID = 1` at `+0x20`.  That fixes the `tkhd` payload base at `node+0x14`
and therefore **width = `node+0x60`, height = `node+0x64`** (16.16).  Both slots
still hold the canary after the constructor and after its first child
`+0x86C33C` (`artifacts/scratch/og-swarm/m2b/track_node_watch.json`,
`tkhd_dims_writer.json`).

The box emitter `+0x86F4D4` reads them in order (`+0x86F558` → `+0x85CD1C`,
`+0x86F560` → `+0x85CD1C`).  Executing only that slice with the slots stamped
`3840<<16` / `2160<<16` and the field writer stubbed reproduces
`r0 = 0x0F000000` then `r0 = 0x08700000` (`tkhd_emit_probe.json`,
`passes_width_then_height: true`).

Three independent scans find **no store** to either slot: direct
`str/strh/strd [rX,#0x60]`/`[rX,#0x64]` over `+0x840000..+0x880000` (0 hits), an
adjacent `+0x60`→`+0x64` pair over the whole `.text` (0 hits), and
`add rX,rB,#0x60` followed by a store over `0x870700..0x872600` (0 hits).  The
geometry seam for OpenGateA2 is therefore the emitter — captured `+0x860054`,
width/height slice captured `+0x8600D8` — not a dimension setter.

### 3.4 Two closed-set user-space geometry gates (OBSERVED + UNICORN_VERIFIED)

| gate | location | content |
| --- | --- | --- |
| A | `MprLibCore::GetPictureSize` `+0x87F6AC` | `tbb` over 13 `MPR::VResolution` values → fixed `(w,h)`; enum 3 = **3840×2160**; enums 4/10/11 log and write nothing |
| B | `AviSeqCommon` `+0x272570` | `memcpy` of an 18 × 12-byte table from `+0x97A0AC`, linear `(u16 w, u16 h, u8 flag)` → `u32 size_id`; 3840×2160 → **13** (flag 0) / **14** (flag 1); miss returns `0x32000002` |

Unicorn execution of the pinned bytes reproduced both exactly, including
`3200×2160`, `3240×2160`, `3264×2160` and `3840×2560` all failing gate B with
`0x32000002` and leaving the out-pointer untouched.

Gate B is called by exactly three functions, identified by their own strings:
`RecStartAvcHdContent` (`+0x2B4F6C`), `RecStartMp4Content` (`+0x2B95A0`) and
`RecStartXavcContent` (`+0x2BCDD0`), all `sources/avi_if/AviSeqRec.cpp`.
`RecStartXavcContent` passes `u16[param+8]`, `u16[param+0x0a]`, `u8[param+0x0c]`
straight into the lookup, so the transport field can carry a 3:2 width; only the
table row is missing.

**Where the size id goes (OBSERVED).** `[r7+0x04]` holds the gate-B `size_id`.
`RecStartXavcContent` marshals an 11-argument block and at `+0x2BD02A` calls
`+0x328080` with `r3 = size_id` (width in `r1`, height in `r2`, seven further
stack words).  `+0x328080` (2,100 B, 110 callees) identifies itself through its
own strings as the `CS_FlashAcsr` content-record entry
(`CS_FlashAcsr::MarkDcfContentRecStart([I] width = %ld, [I] height = %ld, …)`)
and re-emits the same block at `+0x3280D6` as a message with id `0x2B` through
the 16-byte post wrapper `+0x330780` (594 call sites, no callees).  So the flow
is `gate B → RecStartXavcContent[r7+4] → +0x328080 → message 0x2B via +0x330780`;
the frame rate (`u8[param+0x28]`, validated by `+0x272CA8`) rides the same call
as stack argument 6.

### 3.5 XAVC S sidecar metadata (OBSERVED)

One function, `+0x90F848` (7,252 B, `DB/NRTMeta/xavcIfo_CommonNRTMeta.cpp`),
emits the whole `NonRealTimeMeta` XML in this order: `<NonRealTimeMeta>` →
`<VideoFormat>` → `<VideoRecPort>` → `<VideoFrame videoCodec= captureFps=
formatFps=>` → **`<VideoLayout pixel= numOfVerticalLine= aspectRatio=>`** →
`</VideoFormat>` → `<AudioFormat>` → `<SubStream>` → `</NonRealTimeMeta>`.
`numOfVerticalLine` and `aspectRatio` are the only non-`tkhd`/`stsd` fields that
encode height and 16:9.  No `0x0F00`/`0x0870` immediate exists in the writer, so
the values are runtime data.

### 3.6 `libObj.so` display surface is primitives only (OBSERVED, negative result)

80 display/renderer/aspect-named exports were checked; **all 80 have zero
in-library callers**.  `GRM_fbrmSetScreenPreference` (`+0x65E7CC`, 88 B) maps a
1..4 index to a preference code (`0xE800..0xE803`) and calls one dispatcher
(`+0x70D154`); it writes no rectangle and has no internal caller or pointer.
No export carries `Aspect`, `Viewport`, `Crop`, `Window`, `MovieFrame`,
`AngleOfView` or `MagRatio`.  The 16:9 live-view box is therefore not bound in
`libObj.so` — upstream of both libraries.

### 3.7 `libObj → libmpr` bridge (OBSERVED)

1,444 UND function imports vs 3,020 libmpr exports → 339 bound symbols, 334
movie/encoder relevant, all of class **`MprIf`** (`MprIfMcmd`/`FeaIf`/`FeaCore`
are not imported at all).  Verbatim manifest with libmpr vaddrs:
`artifacts/scratch/og-swarm/o2b/mpracsr_imports.json`.  libObj entry points:
`ModelMovieRecToInstance` `+0x6190A4`; `ObjMovieRecorder_Create/Destroy/Init/
Exit/RegisterCommand/UnregisterCommand` `+0x8F8B54..+0x8F8BB0` (4–38 B each,
zero in-library callers).  Proxy recording is a separate command surface
(`SetProxyRecMode`, `SetProxyFormat [-R/-C/-Q/-A/-V]`,
`RsrcAcsr4KProxyRec`), so it cannot widen the main stream.

### 3.7A `MprIf` parameter/state-guard contract (OBSERVED)

85 lifecycle members were measured (`artifacts/scratch/og-swarm/m1b/
lifecycle_contract.json`).  The pattern is uniform: the `MprIf` façade rejects a
null parameter block (`cbz r1`/`r3`) and forwards; **all enum range checks live
in `MprLibCore`** — `GetPictureSize` `cmp r0,#0xc`, `GetPictureQuality…`
`cmp r0,#0xe`, `GetPictureType…` `cmp r0,#3`, `GetPictureAspect…` `cbz r0` /
`cmp r0,#1`, `GetCodecInfo…` `cmp.w r0,#0x1000` / `cmp r0,#0x40`.  The resolution
crosses `MprIf` only through `SetRecDefinition(VResolutionParam,…)`
(`+0x8A5268`, 76 B, `cbz r1`) and the aspect through `SetRecAspect(VAspectParam,…)`
(`+0x8A52B4`, 76 B, `cbz r1`), so a raw `(w,h)` never crosses that boundary.

### 3.7B Display entry points exercised (UNICORN_VERIFIED, phase 3.2(c))

`GRM_fbrmSetScreenPreference(1..4)` returns 0 and passes exactly
`0xE800..0xE803` to the dispatcher `+0x70D154` with **no store outside its own
frame**; indices 0 and 5 return `0xFFFFD8F1` and only write the diagnostic
counter `0x013EFAE4` (1 and 2).  `ObjRenderer_Create` allocates `0x2A8` bytes
through the `0x0FD974` veneer and stops at an unresolved external vtable
dispatch (`pc=0x00000020`).  Phase 3.2(c) therefore completes as an explicit
non-existence result: there is no 3:2 viewport/crop/aspect candidate in
`libObj.so` to exercise (`artifacts/scratch/og-swarm/verify/unicorn_display.json`).

## 4. Cross-build translation (OBSERVED)

Dynamic-symbol intersection: libmpr 3,124 matched / 3,041 byte-identical
(97.34 %), delta clusters `-0xF480` (2,202), `-0xF478` (501), `-0x1428` (305),
`-0x122C0` (63), `-0x11B58` (40), `-0x1448` (13); libObj 1,900 matched / 1,518
identical (79.89 %), delta clusters `-0x78` (1,437), `-0x70` (240), `-0x80`
(74), `0` (56), `+0x940` (42), …

There is no global delta.  Two objects in one module disagree: the
`AviSeqCommon` lookup moves `-0x1448` while its 216-byte table moves `-0xF478`
(captured `+0x96AC34`).  Hazards found for OpenGateA2:

* `RecStartXavcContent` and `RecStartAvcHdContent` share the identical 12-byte
  prologue `f0b597b00e4605460aaf0620`; a 12-byte "unique pattern" hook cannot
  distinguish them (they differ from byte 12).
* `ObjMovieRecorder_Create` / `ModelMovieRecToInstance` 16-byte patterns are also
  not unique in the captured libObj (shared wrapper family).
* `GetPictureSize` (`tbb [pc]`), `GRM_fbrmSetScreenPreference` (`add r3, pc`),
  the NonRealTimeMeta writer (`ldr r0,[pc,#0x224]`) and
  `ObjMovieRecorder_Create` (`movw` + `blx`) are not copyable into a
  relocation-free trampoline.
* `ObjRenderer_Create` has delta `0` in both builds.
* `+0x8705D4` needs a **20-byte** stock copy; 12 and 16 both split a 32-bit
  `ldrh.w`.

## 5. Unicorn verification (UNICORN_VERIFIED)

`artifacts/scratch/og-swarm/verify/unicorn_verify_opengate.py` maps every
`PT_LOAD` of the pinned updater `libmpr.so` (p_memsz zero-fill included), stubs
`memcpy@plt` and the loggers with recorded interceptions, and executes the
original bytes:

* gate A: all 13 enums, results as in §3.4;
* gate B: `memcpy(dst=0x7effef10, src=0x97a0ac, n=216)` observed, then 13/14 for
  the 4K rows and `0x32000002` for all four Open Gate candidates;
* prologue replay: the 20 stock bytes of `+0x8705D4` execute to the end of the
  copy without a fault.

Four further bounded harnesses back §3.3A and §3.7B:

| harness | result |
| --- | --- |
| `m2b/track_node_watch.py` | builds the 0x2D8-byte node; 41 stores, `+0x60`/`+0x64` left at the canary |
| `m2b/tkhd_dims_writer.py` | neither the constructor nor child `+0x86C33C` writes the width/height slots |
| `m2b/tkhd_emit_probe.py` | slice `+0x86F558` passes `0x0F000000` then `0x08700000` (stamped 3840/2160) to the field writer |
| `verify/unicorn_display_check.py` | the display entry points carry a preference code only; 3.2(c) non-existence |

## 6. Limits

* Who fills `node+0x60`/`node+0x64` is the caller of the track-node constructor
  (`+0x8581F0` dispatch); with no store to either offset anywhere in the muxer
  (§3.3A) the slot stays zero unless that caller writes it.
* The consumer of message id `0x2B` posted through `+0x330780` is outside
  `libmpr.so` and was not traced.
* Per-call-site string attribution inside `libObj.so` is not recoverable with a
  literal-pool scan: zero literal, reloc-slot, `movw/movt` or raw-pointer
  references exist to the movie-recorder monitor strings even though 10,166
  literal refs into `.rodata` exist overall.
* Nothing here is a physical result: no clip was recorded, no camera was
  touched, and no claim is made that a table edit alone produces 3:2 output.

## 6A. Repository gates

* `libmpr_dashboard --check` = **13.74 %** (12 / 3,020 / 998 / 37,576 / 586),
  `libobj_dashboard --check` = **13.28 %** (10 / 1,853 / 1,548 / 60,213 / 1,919);
  `knowledge_map check` OK.
* Full suite: `3,180` run, `182` skipped, **3 failures**.  All three were
  reproduced with every file this record touched reverted to `HEAD`
  (`artifacts/scratch/og-swarm/baseline/baseline_unittest.json`,
  `all_restored: true`): the daemon pin (`apps/camera-daemon/build/a6400-lived`
  is 856,320 B vs the pinned 632,812 B), the `av-cam.bin` pin
  (`size=16803048`), and `find_pmca_dir` finding the long-standing
  `Sony-PMCA-RE/` checkout.  They are environmental, not caused by this work.

## 7. Next boundary (OpenGateA2 specification)

1. Patch gate B's **captured** table row (`+0x96AC34 + 12·row`) rather than a
   code hook, and re-read the `size_id` the XAVC S start path uses.
2. Hook the real writers using captured addresses and the copy lengths in §4
   (`trak` node `+0x861154` copy 20; `mdia` serializer `+0x860B14` copy 12;
   `ftyp/moov` serializer `+0x8606E8` copy 16), never `+0x8612AC`/`+0x8615F4`.
3. Treat `<VideoLayout numOfVerticalLine aspectRatio>` (writer captured
   `+0x9003C8`) as a required consistency check, not as a patch target
   (PC-relative prologue).
4. Instrument `RecStartXavcContent` (`+0x2BB9A4`) with a ≥16-byte match that
   includes the first `bl` displacement to avoid the shared prologue.
5. Re-read the id-0 `0xAC`/`0x34`/`0x1A4` output descriptors from `E0753`; the
   gate results here do not change them.

## 8. Reproduce

```powershell
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\common\preflight.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\common\build_xrefs.py libmpr_updater libobj_updater
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m2b\locate_mp4_writers.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m2b\undef_provider_audit.py artifacts\dumps\a6400-live-lib\libmpr.so Xavc
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m2b\plt_caller_audit.py libmpr_updater
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m2d\decode_sizeid_table.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\o2b\build_import_manifest.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\o2d\display_policy_exports.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m2e\nrtmeta_writer.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\verify\xbuild_table.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\verify\unicorn_verify_opengate.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\verify\unicorn_display_check.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m2b\track_node_watch.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m2b\tkhd_emit_probe.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\m1b\lifecycle_contract.py
.\venv\Scripts\python.exe artifacts\scratch\og-swarm\baseline\baseline_unittest.py
```

Strand reports: `artifacts/scratch/og-swarm/{m2b,m2d,m2a,m1b,m2e,o2b,o2d_o2a}/REPORT.md`,
`artifacts/scratch/og-swarm/verify/{XBUILD_REPORT.md,UNICORN_REPORT.md}`.
