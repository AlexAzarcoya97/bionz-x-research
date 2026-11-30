# E9286 - ILCE-6700 AP: the OSD mix does not read `0xF280C000` or `0xF30A1000`; the VFX unit pages and AIF pages are write-side, and the mix's blocker is the completion path

Date: 2026-11-30. Static analysis only: no QEMU run, no camera, USB, SD or host `/dev/mem`
access, no Ghidra rename/retype/save/re-analysis. Follows the gap survey item 1.5
(`artifacts/a6700-boot/analysis/a6700-simulator-gap-survey.md`), the MMIO histogram rows 10 and
15 (`artifacts/a6700-boot/analysis/mmio-histogram.md`) and the display-path notes
(`artifacts/a6700-boot/analysis/display-output-path.md` §1-§4,
`artifacts/a6700-boot/analysis/panel-scanout-static.md` §2). Compare
[E9228](9228-a6700-cp-f3411008-family.md) and [E9247](9247-a6700-cp-f348-group.md) for the
census/contract style. Labels: **[O]** observed in bytes, decompiler output or a recorded run;
**[I]** inference; **[A]** assumption (a chosen value or a proposal, not derived); **[U]** unknown.

**Result.** The gap survey's premise for item 1.5 is not supported by the static evidence.
`vdt_flow_osd_mix` (`FUN_ffffffc0011c3550` in the v2 program) contains no `0xF28xxxxx` and no
`0xF30A1xxx` literal and reads no MMIO. It takes its geometry and frame address from its request
struct (`param_2`), which the UI fills over the `osdTrans` message. Its VFX programming goes to
the VFX unit pages `0xF3001000`, `0xF3011000` and `0xF3101000`, which are write-only in the
decoded chain. The reads that the histogram attributes to `0xF280C000` and `0xF30A1000` all occur
at `t = 9.58386 s`, which is AIF/clock initialisation and not per-frame mix work. A composited
frame is therefore blocked by the **absence of a VFX completion signal** (the
`m_wait_vfx_comp_queue` path, not yet traced), not by a read-zero MMIO value. This record does
not prove that: a run is needed (§7).

## 1. Inputs and tools

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/av-cam.bin` | 13,805,416 B, SHA-256 not recomputed in this record; size `0xD2A768` |
| Ghidra `av-cam-a6700.elf` (v1) | AARCH64:LE:64:v8A, image base `ffffffc001000000`, memory 13,805,536 B, 12,052 functions |
| Ghidra `av-cam-a6700-v2.elf` (v2) | same language and base, memory 13,805,536 B, 12,892 functions |
| Ghidra use | read-only `get_functions` (decompile, callees, callers); nothing renamed, retyped, saved or re-analysed |
| capstone 5.0.7 | `~/qemu-a6700-build/venv/bin/python -I`, AArch64 decode of the flat file |
| Static checks | `artifacts/a6700-boot/analysis/vfx_mix_census_check.py` (git-ignored, §8) |

**Address convention [O].** Both programs place the image at `ffffffc001000000`, and
`file_offset = VA - 0xffffffc001000000` reproduces the AArch64 prologues at the Ghidra
function starts (for example `ffffffc0012e42b4` = file `0x2E42B4` = `sub sp, sp, #0xd0`, the
`ddl_VfxEffectTransferStart` neighbourhood). **Conflict [U]:** `AVCAM_RESEARCH_MAP.md` and the
PA note in `AGENTS.md` describe the image at `0x635c6000` as ARM32 (`VA = 0x635c6000 +
file_offset`). Decoding the same bytes as Thumb at file `0x1C3550` gives non-prologue junk, so
these records do not reproduce under the ARM32 convention. This record uses the AArch64 Ghidra
convention and does not resolve the conflict. `tools/research/a6700_address_map.py` has no
`av-cam` entry, so conversions here were done by hand against the file.

**Program choice [O].** The mix builder `FUN_ffffffc0011c3550` exists only in v2 (v1 reports
"no function" at that address). `FUN_ffffffc0012e423c` (containing `ddl_VfxEffectTransferStart`
entry `0x12e42b4`) and the VFX writers exist in both.

## 2. Census of the accessed `0xF28…`/`0xF30A…` pages

### 2.1 How the addresses are built [O]

No `0xF280C000`-family literal sits in a literal pool or a data table. The AP code builds them with
`movz x8, #0xF280, lsl #16` followed by `movk x8, #<low>`, then one `ldr`/`str` off that register.
Capstone prints the `movz` as `mov w8, #-0xd800000` (that is `0xF2800000`). The VFX unit bases are
data: the table `DAT_ffffffc0013f12c0` (file `0x3F12C0`) holds `{0xF3010000, 0xF3000000,
0xF3100000, 0xF3010000}`, and each VFX accessor adds `+0x1000` (`FUN_ffffffc0012e1e4c`,
`FUN_ffffffc0012e1b4c`).

### 2.2 F28xxxxx AIF family (`0xF280B000..0xF280DFFF`) [O, offsets; counts approximate]

Accessors cluster at `ffffffc00129b60c..ffffffc00129c344` (about 90 short getter/setter
functions) and at `ffffffc0012a699c..ffffffc0012a72d4`. Counts come from a sequential
register evaluator over the two windows. Its base tracking does not reset at function
boundaries, so some counts may include stale bases. The offsets and the direction of each
access are reliable; the counts are not exact.

| Page + offset | R | W | Note |
| --- | --- | --- | --- |
| `F280D000 +0x000` | 31 | 19 | AIF control word (histogram: `+0x000 = 0x10`) |
| `F280C000 +0x000` | 1 | 1 | |
| `F280C000 +0x004` | 13 | 9 | histogram: read 8x |
| `F280C000 +0x008` | 10 | 10 | histogram: 6 reads, value `0x80000` |
| `F280C000 +0x00C` | 3 | 2 | histogram: 3 reads, `+0x00C = 1` |
| `F280C000 +0x010`, `+0x018` | 0 | 1, 2 | |
| `F280C000 +0x040/+0x044/+0x048` | 13 each | 7 each | read/write pairs |
| `F280C000 +0x100` | 21 | 6 | **poll candidate** (see §4) |
| `F280C000 +0x110` | 19 | 1 | **poll candidate** (see §4) |
| `F280C000 +0x114/+0x118/+0x11C` | 1 / 1 / 1 | 0 / 1 / 0 | |
| `F280C000 +0x120/+0x12C/+0x130` | 0 | 2 each | stored in a clear-then-write sequence |
| `F280C000 +0x134..+0x144` | 0 / 1 | 1 each | |
| `F280C000 +0x164/+0x168/+0x16C` | 0 | 1 each | |
| `F280C000 +0x200`, `+0x214` | 0 | 1 each | |
| `F280C000 +0x290/+0x294` | 2 / 2 | 1 each | |
| `F280C000 +0x330`, `+0x424` | 1 each | 0 | read-only in the decoded set |
| `F280C000 +0x714` | 0 | 3 | histogram: `0x714` not in top list |
| `F280B000 +0x000` | 18 (`ldrb`) | 0 | reached through `FUN_ffffffc0012a5dfc(0xf280b000)`; `FUN_ffffffc0012a72d4` writes `+0x1200` of a per-unit struct (`*0x80` stride) and the channel array at `base + ch*0x10` |

The histogram's F280C000 rows (`+0x004:8`, `+0x008:6`, `+0x00C:3`, `+0x400:2`) and writes
`+0x430..+0x46C` (`0x7FFFFFFF`, `0xFFFF7FFF`, `0x003F003F`) match this census. The
`+0x400`/`+0x430` sites appear in the same accessor cluster (`0xf280c400`, `0xf280c430`).

### 2.3 F30A1000 (`0xF30A1000`, `+0x200/+0x280/+0x2A0/+0x2A4`) [O]

Three words `0xF30A1000` (file `0xBDB828`, `0xBDB840`), `0xF30A1200` (`0xBDB830`) and
`0xF30A1280` (`0xBDB848`) sit inside the data block at `ffffffc001bdb828`. Those words form a
register list, not an MMIO accessor table, and their readers were not attributed (the page-level
`adrp` scan finds ~400 unrelated references to `0xffffffc001bdb000`) **[U]**. The histogram
shows writes of `+0x200=0x10`, `+0x280=0x21`, `+0x2A0=0x0146E000`, `+0x2A4=0x00760905` at
`t = 9.58 s`. `0x0146E000` looks like a DRAM address and `0x00760905` a size/format word **[I]**.
`0xF30A0000` (file `0x3F1168`) appears once as a plain word, and no code path was found for it.

### 2.4 VFX unit pages (`0xF3001000`, `0xF3011000`, `0xF3101000`) [O]

Writers from the `ddl_VfxEffectTransferStart` chain (decompiled, v1):

| Function | Writes (page = table entry + `0x1000`) | Other |
| --- | --- | --- |
| `FUN_ffffffc0012e1e4c` (`param_2` = unit) | `+0xFC` control word, built from layer flags at `+0x00..+0x1C` (`0x1100` when `param_2 != 0`); then `DataSynchronizationBarrier` | global `DAT_ffffffc001bb56b4` shadows the value |
| `FUN_ffffffc0012e1b4c` | `+0xC0`, `+0xC4`, `+0xC8` (three packed 14-bit x/y pairs) | barrier |
| `FUN_ffffffc0012e5074` (rect/effect setup) | calls the two writers above and `FUN_12e1c0c`, `FUN_12e1ccc`, `FUN_12e1d8c` (same pattern) | builds the 5-layer block from the `0x70` descriptors |
| `FUN_ffffffc0012e4eac` (per-layer rect) | reads only heap layer descriptors (`+0x20/+0x24` sizes, `+0x28/+0x30`, `+0x180/+0x184`) and `FUN_12e4ce8` | no MMIO read |
| `FUN_ffffffc0012e4ce8` | software state `+0x150/+0x1C0/+0x230` only | no MMIO |
| `FUN_ffffffc0012e016c` | clears software `DAT_ffffffc001bb56b8/c4/d0` | no MMIO |

No function in the decoded VFX chain reads a VFX unit register back. The VFX hardware completion
therefore cannot be inferred from these functions.

## 3. What `vdt_flow_osd_mix` reads (the mix path) [O]

`FUN_ffffffc0011c3550` (v2 name, log `vdt_flow_osd_mix.cpp:0x14f`, "exec vfx_start(effect:%s)
in_pin(h:0x%06X)"):

| Request field (`param_2`) | Read by the mix | Meaning |
| --- | --- | --- |
| `+0x60` (byte) | `THRU` (`0`) or `OVERLAP` (`!= 0`) | effect select; `0x10000` / `0x10006` |
| `+0x10` (u32) | in-pin handle in the log | DMM handle |
| `+0x46`, `+0x48`, `+0x4A`, `+0x4C` (u16) | layer geometry for the THRU branch | size/offset |
| `+0x4E`, `+0x50` (u16 pointers) | layer offsets | |
| `+0x78` (u64) | layer source address (`0x20002` branch) | frame base (buffer address) |
| `+0x6C` (u16) | layer size for the `0x20002` branch | stride/size |
| `+0xAD`, `+0xAC`, `+0xA8` | per-layer enable bytes | |

The mix then calls `FUN_ffffffc0012e42b4` (`ddl_VfxEffectTransferStart`) with a `0x360`-byte effect
block. **So the frame base is read from the request struct, not from `0xF280C000` or
`0xF30A1000`.** That matches `panel-scanout-static.md` §2.1, where userland sets `SetData_Image_*`
and `Address_For_Mix`, and `osdTrans` only forwards them.

**Consequence [I].** A plain-storage window on `0xF280C000`/`0xF30A1000` would satisfy the boot-time
accessor writes and the `+0x004/+0x008/+0x00C` read-backs, but it would not change the mix. The
mix's output depends on `ddl_VfxEffectTransferStart` finishing and posting the completion that
`m_wait_vfx_comp_queue` waits for (`FUN_11c4114`, the comp handler that calls `FUN_11c3550` and
`FUN_11c3b0c`). The completion source is not yet traced **[U]** (§7).

## 4. Hardware-set bits and the poll risk [O/I/U]

- **[O]** No decoded VFX writer reads a unit register back, so no VFX status bit is polled in the
  mix chain. The writers only issue `DataSynchronizationBarrier`.
- **[O]** `F280C000 +0x100` (21 reads, 6 writes) and `+0x110` (19 reads, 1 write) are read in
  accessor functions, and `F280D000 +0x000` (31 reads) is read in many. These are **candidates**
  for a poll-or-readback loop. They are not confirmed as loops, because the census does not
  identify the calling loop **[U]**.
- **[I]** Plain storage is exact for write-then-read-back registers. It is unsafe for any bit the
  AIF hardware sets itself (a done or ready flag). The `+0x110` read-back is the one to check
  first. If a loop polls it, plain storage spins; a fixed `0` returns forever. The run in §7
  must show whether any PC loops on these reads.
- **[O]** No hardware-set bit was found on the VFX unit pages. Completion is therefore expected
  to come from an interrupt or an event, not a status read **[I]**. That is unconfirmed.

## 5. Gap-survey corrections [O]

| Gap-survey claim (item 1.5) | Static finding |
| --- | --- |
| "`vdt_flow_osd_mix` reads `0xF280C000` and `0xF30A1000` as zero" | Not supported: no MMIO read in the mix builder or the VFX chain. The reads are at `t = 9.58 s` (init). |
| "first frame base written to VFX read back by av-cam's mix" | The frame base comes from the request struct `+0x78`, not from VFX MMIO. The mix does not read VFX MMIO back. |
| "real model" | Only AIF init and VFX unit writes exist. The completion path is the blocker. |

## 6. Proposed minimal opt-in contract [A]

Default is off for both options; the existing `a6700-f2` catch-all stays the default for every
other page.

| Option | Pages (4 KiB each, plain storage) | Semantics | Not modelled |
| --- | --- | --- | --- |
| `aif-window=on` | `0xF280B000`, `0xF280C000`, `0xF280D000`, `0xF30A1000` | 32-bit RW, zero reset, read-back = last write, no side effects | any `+0x100/+0x110` status bit (until §4 is resolved); `F280C000` pages beyond these four; the `0xF30A1200/1280` pages (not yet counted) |
| `vfx-unit-window=on` | `0xF3001000`, `0xF3011000`, `0xF3101000` | 32-bit RW, zero reset, plain storage; writes to `+0xC0/+0xC4/+0xC8/+0xFC` are stored | completion, scanout, any hardware-set bit; the VFX register pages `+0x000..+0xBF` (unused in the decoded set) |

**Explicit not-modelled list [A].** VFX completion IRQ or status; the DMA of the frame into
DRAM; scanout to a panel; the AIF hardware status bits; the `0xF3021000` and `0xF3031000` GPE
neighbours (remain catch-all).

**Expected next boundary [A].** With the windows on, the first `draw` should reach
`ddl_VfxEffectTransferStart`. The next stop should be the wait on the VFX completion (`comp`
queue) rather than an unmapped MMIO access. If the wait spins on a `+0x100/+0x110` read, the
§4 poll risk is confirmed and the window must be narrowed.

**Why the window alone is not enough [I].** The gap survey assumed the mix waits on MMIO. The
decoded chain says it waits on a software completion. A window only removes the read-zero
exposure; it does not produce completion.

## 7. Observer-free acceptance rows and the next run [A]

Per E9211 and AGENTS §4, observer-free runs come first. A `--mmio-stop off` diagnostic run is the
first receipt, with `tools.research.a6700_run` (no gdbstub, no single-stepping).

| Row | Check | Pass when |
| --- | --- | --- |
| A1 | `--mmio-stop off` with `aif-window=on vfx-unit-window=on`, page dump | the `a6700-f2` unimp counts for the six pages drop to zero, and the stored values equal the last write |
| A2 | the same run | `draw` count increases and `ddl_VfxEffectTransferStart` entry is reached (trace PC `0xffffffc0012e42b4` equivalent via the QEMU TB trace, no gdb) |
| A3 | the same run | no new `UNMAPPED`, no exception-monitor abort; the next unmapped access (if any) is named with PC and address |
| A4 | completion check | the comp queue receives an entry, or the stop names the missing completion source (PC and wait address) |
| A5 | control | the same run with both options off reproduces today's 61 tripwire hits in `run/ui-osd-213340` |

**Next run [A].** `tools.research.a6700_run` with `--mmio-stop off`, the two options on, and
the page dump for `0xF280B000..0xF280DFFF`, `0xF30A1000` and `0xF3001000/F3011000/F3101000`.
Pass `--osd-dump` only after A2.

## 8. Static checks and receipts

- `artifacts/a6700-boot/analysis/vfx_mix_census_check.py` (git-ignored) re-derives: the VFX unit
  table `{F3010000, F3000000, F3100000, F3010000}`, the F30A1000/1200/1280 words, the
  `sub sp,sp,#0xd0` prologue at file `0x2E42B4`, and that the mix builder range (`0x1C3550..`)
  holds no `0xF280C000`/`0xF30A1000` literal.

```
PASS vfx-unit-table: 0xf3010000 0xf3000000 0xf3100000 0xf3010000
PASS f30a1-table: 0xf30a1000 0xf30a1200 0xf30a1280
PASS ddl-vfx-start-region: first word 0xd10343ff (sub sp,sp,#0xd0)
PASS osd-mix-builder-no-literal: hits=[]
exit=0
```

Commands used:

```
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/vfx_mix_census_check.py
```

The AArch64 accessor census was produced in the scratch directory with capstone over the windows
`ffffffc00129b000..ffffffc00129c400` and `ffffffc0012a6900..ffffffc0012a7400` (sequential
register evaluator, §2.2). Those scripts are not committed.

Ghidra calls (read-only): `get_functions` with `decompiled_code`, `callees`, `callers`, `signature`
for `0xffffffc0012e42b4`, `0xffffffc0012e517c`, `0xffffffc0012e4eac`, `0xffffffc0012e1e4c`,
`0xffffffc0012e1b4c`, `0xffffffc0012e9cac`, `0xffffffc0012e016c`, `0xffffffc0012e4ce8`,
`0xffffffc0012e9d10`, `0xffffffc0012e5a24` and `0xffffffc0011c3550` (v2).

## 9. Open questions

1. **[U]** Which function posts the VFX completion that `m_wait_vfx_comp_queue` consumes, and
   what sets it (IRQ, a kernel call, or a software timer)? This decides whether any MMIO window
   helps at all.
2. **[U]** Which loop, if any, reads `F280C000 +0x100/+0x110` and `F280D000 +0x000`? The census
   gives sites but not the calling loop.
3. **[U]** Who reads the `0xFFFFFFC001BDB828` register list (`F30A1000`/`1200`/`1280`)? The
   page-level `adrp` scan is too broad; an exact-target xref from Ghidra is needed.
4. **[U]** The AArch64 vs ARM32 convention conflict (§1) must be resolved before any `0x635c6000`
   address from the AVCAM map is reused.
5. **[U]** The census counts are approximate (stale-base leakage). A per-function Ghidra pass is
   needed for exact counts.

## 10. Exact commands

```
$HOME/qemu-a6700-build/venv/bin/python -I artifacts/a6700-boot/analysis/vfx_mix_census_check.py
```

Ghidra (read-only, shared instance): `get_functions` for the addresses in §8, with programs
`av-cam-a6700.elf` (v1) and `av-cam-a6700-v2.elf` (v2).

No `knowledge_map build`, no `render_research_status --write`, no QEMU run, no commit.
