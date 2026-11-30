# E9280 - ILCE-6700 CP: prioritized roadmap of the remaining first-touch windows from `0xF3A2F804` to the CP link send path

Date: 2026-11-30. **Static analysis and receipt reading only.** No QEMU run, no camera,
USB, SD, host `/dev/mem` or service-mode access, no machine, runner, test or shared-document
edit, no `knowledge_map build`, no `render_research_status --write`. Every measurement
below is quoted from a preserved receipt of an earlier record; every prediction is labelled
**[A]** and has not been run. Labels: **[O]** observed in image bytes, a Ghidra decompile, a
recorded guest measurement or the machine source; **[I]** inference from [O]; **[A]** a
chosen model rule or a derived prediction, not measured; **[U]** unknown.

**Result.** The measured frontier is the write of `0x440` to `0xF3A2F804` (PC
`0x0054017C`, group-1 `TDL::TdlAif` open). It is not the end of a short list: the whole
remaining AIF/CAM init is built by one constructor, `FUN_0077311A` (called from
`FUN_00760B70`), after the port walk of E9228. Thirteen 4 KiB pages of that constructor are
still unmapped at the frontier: eight are already in the measured first-touch list (E9269
`cp-run-224` / E9278 `cp-run-231`) and five are derived from the same decompile (the CAM1/CLV
copies). Eleven of the thirteen are plain-storage pages; **two contain a busy-poll** -
`0xF3830000` and its CAM1 copy `0xF3930000` (`FUN_00262E34`: write `+0x800 = 1`,
`+0x810 |= 1`, then spin while `+0x810` bit 0 or bit 16 is set). With plain storage the
guest's own write persists and the poll never exits - the window would **wedge**, not fail
closed. The link itself is already initialised at boot: `PCIEIF_INIT` runs before `tsk_init`
and `PCIeIF Trigger to other chip` is boottime line 16; the CP's send threads are already
activated and block only on `snd_init_done` (`0x019CA570`). So the CP-side `cp-link` frame
does not need a new device model: it needs the guest to stay alive past the AIF/CAM init and
past the ~1.5 s BELL, and a peer WRITE it can answer. The shortest route is therefore (a) the
six counted TDL/AIC pages (two mechanisms already implemented as `cp-tdlaif-ports` /
`cp-camtdl-ports`), (b) a bounded page journal to enumerate the tail instead of guessing it,
(c) the AIF control pages, (d) the `+0x810` contract, (e) the existing
`--cp-dmac-model --cp-link` plus a peer BELL after 1.5 s.

## 1. Inputs and identities

| Item | Identity |
| --- | --- |
| `artifacts/a6700-boot/cp-fw/cpapp-b.bin` | 17,892,024 B, SHA-256 `61b7fe5c0ce227ea865d799b81fe77ae359b7c5dcd39d13c9c2241d9cad23559` |
| `analysis/cp-preload-smoke/Backup-mapB.bin` | `dd90714328fc9eccadf10567c4fefef4a472c1de1774d79e5121a4b287de123e` |
| `cp-fw/DmmCfg.bin` (preloaded at `0x09A08E00`) | `c1d7f0aa9032d4db816195985a15749970586a489b36a8ad43c335e54fba65cd` |
| `cp-fw/tomco.txt` | `02b202a9b4fbf7bdcbe93d032bfe475a21859019a3c02d1766ac133a779650d3` |
| `cp-fw/loader_spi.bin` / `MIS.bin` | `314d372d0d2b9883c3b9dc04b40389edb3100e6d5ef529633cc427c3d0cab72e` / `4cd3e9bc3a0a4aec4793bff77e7ca4dccdba8637212cd632cdc5ecbe550daf98` |
| `analysis/cp-loader-exec/rec-table.bin` / `bksb.bin` | `752c323149fa7259a9a00c2251f68d313164c645000108f72d78e9ca89d857c8` / `933093817ce63fc153225392cd4945cf5abf60be955e612b2bfb22eecae0a534` |
| Receipt `cp-run-224-camtdl-ports-n5-diag` (E9269) | stop `0xf3a2f804`; boottime `319b4d45b36be269b9f333d732f29ac22fd98179bc98e79e32a1dd8955a5bb22` |
| Receipt `cp-run-231-alias-diag` (E9278) | same boottime SHA-256; first unmapped `0xf3a2f804` |
| Receipt `cp-run-230-alias-couple` (E9278) | fail-closed live stop: write `0xf3a2f804` val `0x440`, PC `0x0054017c` |
| Ghidra 12.1.4 `cpapp-b.bin` (read only) | `get_functions` decompile of `FUN_0077311A`, `FUN_00262E34`, `FUN_0076C2D6` and the constructors below; language `ARM:LE:32:v7`, `variant_ambiguous = true` |
| Static helper (new, git-ignored) | `artifacts/a6700-boot/analysis/cp-boot-windows/cp_boot_windows.py` (`pages`, `around`) |

Address convention: flat image, Ghidra address = guest VA, **file offset = VA - 0x108000**
(`python -m tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra
--value <VA>`). The group objects are `.bss` (`0x019C9558 + idx*0x1FC`).

## 2. The current boundary and the measured order

### 2.1 Current stop

The newest measured frontier, on both a fail-closed and a diagnostic run, is the AIF open of
group 1 [O E9269 §3, E9278 §5]:

```
cp-run-230/231  a6700-cp: UNMAPPED write addr=0xf3a2f804 size=4 val=0x440 pc=0x0054017c
```

The enabling set is the E9269 set (`--cp-aif-family 9 --cp-f348-window --cp-zpd-window
--cp-camtdl-window --cp-tdlaif-window --cp-camtdl-ports 1`) plus the E9278 pair-0 alias,
which does not move the stop. The record E9279 (`cp-tdlaif-ports`, group 1/2 AIF pages) is
in progress in the working tree at the time of writing; **no run of it exists yet**, so every
statement about its stop is **[A]**.

### 2.2 The measured first-touch order (unchanged since E9269)

`cp-run-231` is the most complete measured list (64 distinct addresses, list full). Grouped by
4 KiB page with the first access, its 12 pages are [O, generated by the new helper]:

```
  1 0xF3A2F000   4 write +0x804  0x00000440 0x0054017c  +0x804 +0x808 +0x818 +0x828
  2 0xF382F000   1  read +0x8    0x00000000 0x00b44894  +0x8
  3 0xF3A58000   4 write +0x804  0x00000440 0x0054017c  +0x804 +0x808 +0x818 +0x828
  4 0xF3858000   1  read +0x8    0x00000000 0x00b44894  +0x8
  5 0xF40A0000   5 write +0x804  0x00000660 0x0054017c  +0x8 +0x804 +0x808 +0x818 +0x828
  6 0xF3C80000   5 write +0x804  0x0000019E 0x0054017c  +0x8 +0x804 +0x808 +0x818 +0x828
  7 0xF3410000   9 write +0x158  0x00000001 0x0076ca86  +0x0 +0x8 +0xA0 +0xA8 +0xAC +0xB0 +0x104 +0x154 +0x158
  8 0xF3412000   2 write +0x4    0x00000000 0x0076cfba  +0x0 +0x4
  9 0xF3820000  12 write +0x158  0x00000001 0x0076c0ec  +0x0 +0x8 +0xA0 +0xA8 +0xAC +0xB0 +0x104 +0x154 +0x158 +0x160 +0x168 +0x170
 10 0xF382C000   1 write +0x14   0x00000001 0x0076c80e  +0x14
 11 0xF3823000   2 write +0x4    0x00000000 0x0076d032  +0x0 +0x4
 12 0xF3830000  18 write +0x158  0x00000001 0x0076cc02  +0x0 +0x4 +0x8 +0x68 +0x6C +0x120 +0x124 +0x158 +0x160 +0x168 +0x170 +0x174 +0x1D8 +0x464 +0x800 +0x808 +0x810 +0x880
```

`cp-run-224` (same flag set but `--cp-camtdl-ports 5`, so the AIC pages are already served)
shows the same order with two more pages before the cap [O]:

```
 13 0xF3833000   2 write +0x4    0x00000000 0x0076d070
 14 0xF3510000   3 write +0x158  0x00000001 0x0076ca86
```

The 64-entry cap is **the** evidence gap: both runs end inside the `0xF383` block
(`0xF3830004` / `0xF35100A0`), so the tail is not measured [O machine source: the list is
capped]. The page-level order is nonetheless known statically from §3.

### 2.3 Who owns the remaining path: `CAM_INIT`

The klog of `cp-run-231` ends in the known diagnostic abort, and the exception monitor names
the task [O]:

```
[current task]
cpu: 3, Task Context,
Running Task: CAM_INIT (tid:0x0000009a)
[Exception Syndrome] cause: 4(data abort) translation fault, page (DFSR: 0x00000807, DFAR: 0x00000000)
```

So the block of §3 is the **CAM_INIT** task's init (the AIF/camera module, cores 2/3), and
the diagnostic's "DFAR 0 at ADAM_BOOT" is a null dereference *inside CAM_INIT*, i.e. downstream
of the same windows. `PCIEIF_INIT` and `PCIDMA_INIT` are a different, earlier init (boottime
lines 9-17). This split matters for the link path (§6).

## 3. What builds the remaining pages: `FUN_0077311A`

`FUN_0077311A` (Ghidra, 2,742 B, called by `FUN_00760B70` after the `FUN_0076F654` port walk)
constructs the whole AIF sub-block set in one pass [O decompile]:

| # | Call | Base | Pages it touches | State |
| ---: | --- | --- | --- | --- |
| 1 | `FUN_007743D0`, `_76FD5C`, `_76FEB8`, `_76F40C`×2, `_26568C`×4 | `0xF3480000` | `0xF3480000/1000/3000/5000` | covered by `cp-f348-window` (E9258) |
| 2 | `FUN_007722F4`, `_774F78`, `_774DB4`×3 | `0xF5800000` | `0xF5800000` | covered by `cp-zpd-window` (E9261); `0xF5801000/7000` still open |
| 3 | `FUN_0076DBFA`×3 | `0xF3400000` | `0xF3400000` | covered by `cp-camtdl-window` (E9263) |
| 4 | `FUN_0076CA60`, `_76C290`, `_76D154`×3, `_76DE6E`×2, `_262A44`, `_77020C/703B4/7042A` | `0xF3410000` | `0xF3410000`, `0xF3412000` | **window W7/W8** (measured) |
| 5 | `FUN_0076C0B2`, `_76C182`, `_76C7EE`, `_76CD46`, `_76C290`, `_76D188`×4, `_262A44`… | `0xF3820000` | `0xF3820000`, `0xF382C000`, `0xF3823000` | **W9/W10/W11** (measured) |
| 6 | `FUN_0076CBF4`, `_76DAEA`, `_76CB8A`, `_262E34`, `_76C290`, `_76D1B4`×2, `_262A44`… | `0xF3830000` | `0xF3830000`, `0xF3833000` | **W12/W13** (measured; W12 needs a contract) |
| 7 | same as #4 | `0xF3510000` | `0xF3510000` | **W14** (measured) |
| 8 | same as #5 | `0xF3920000` | `0xF3920000`, `0xF392C000`, `0xF3923000` | **W15-W17** (`[A]` from the decompile) |
| 9 | same as #6 | `0xF3930000` | `0xF3930000`, `0xF3933000` | **W18/W19** (`[A]`; needs a contract) |
| 10 | `FUN_0076CA60`, `_76C290`, `_76D16E`, `_76D154`×2, `_76DE6E`×2 (third arg `0xF3C00000`) | `0xF3C10000` | `0xF3C10000`, `0xF3C00000`, `0xF3C12000` | **W20/W21/W22** (`[A]`) |
| 11 | `FUN_0076C0B2`, `_76C182`, `_76C290`, `_76D19E`×2, `_262A44`… | `0xF3C20000` | `0xF3C20000` | **W23** (`[A]`) |
| 12 | `FUN_0076CBF4`, `_76DAEA`, `_76CB8A`, `_262E34`, `_76D1CA`×2, `_262A44`… | `0xF3C30000` | `0xF3C30000` | **W24** (`[A]`; needs a contract) |
| 13 | `FUN_0076EA28`×4, `_76E540`, `_2649F8`×3, `_76E9A4`, `_76E01E`, `_76EA7C`, `_262B78`×9, `_76E3F8`, `_7711C4`, `_266668`×4 | `0xF3580000` | `0xF3580000` (already `cp-aif-family` 8), `0xF3581000` (`+0x1400/+0x1404`) | **W25** (`[A]`) |

The page arithmetic is [O]: every constructor stores at `param_2 + <offset>` with `param_2`
the literal base it was called with (decompiles quoted in §5). The unit pattern repeats: a
`+0x158/+0x160/+0x168/+0x170` control page, a `+0xC014`/`+0x3000` page and a `+0x2000` page;
the CAM1 (`0xF392/0xF393`) and CLV (`0xF3C1/0xF3C2/0xF3C3`) copies are the same code with a
different base, so a census of one copy bounds its siblings **[I]** - it is not a substitute
for the sibling's own measured dump.

## 4. Classification

### 4.1 Already covered (do not remap)

| Range | Property | Evidence |
| --- | --- | --- |
| `0xF3411000`, `0xF3511000` | `cp-aif-window`, `cp-aif-window2` | E9228, E9245 |
| 9 AIF/AIC port pages (`0xF3C11000`, `0xF3822000`, `0xF3922000`, `0xF3C22000`, `0xF3832000`, `0xF3932000`, `0xF3C32000`, `0xF3580000`, `0xF3582000`) | `cp-aif-family=9` | E9257 |
| `0xF3480000/1000/3000/5000` | `cp-f348-window` | E9258 |
| `0xF5800000` | `cp-zpd-window` | E9261 |
| `0xF3400000` | `cp-camtdl-window` | E9263 |
| `0xF3A2E000` (pair 0 AIF) and `0xF382E000` (pair 0 AIC, alias of it) | `cp-tdlaif-window` + `cp-camtdl-ports=1` | E9265, E9269, E9278 |

The family pages `0xF382F000`, `0xF3858000`, `0xF40A0000` and `0xF3C80000` are **not** mapped
by the measured N=1 set: they are elements 2..5 of `cp_camtdl_ports_bases` and become windows
W2, W4, W5 and W6 (a count increase only).

### 4.2 Plain page, addable with evidence

| Page | Why plain is exact | Evidence |
| --- | --- | --- |
| `0xF3A2F000` | group-1 AIF page; only `+0x804/+0x808/+0x818/+0x828` are reached, `+0x808` is a `bic`/`str` RMW, no read is branched on | E9277 §2-§4 [O static], E9269 §4 [O measured] |
| `0xF382F000` | group-1 AIC page; only `base+0x08` RMW (ports 26/27/12/13) | E9277 §2 [O], E9269 §4 |
| `0xF3A58000` | group-2 AIF page; same `FUN_00540130` open, same four words, `idx = 2 < 3` so mode `0x440` | E9264 §2 [O], E9277 §8.8 [I]; own census still missing |
| `0xF3858000` | group-2 AIC page; ports 28/29/14/15 | E9268 §2 [O] |
| `0xF40A0000`, `0xF3C80000` | dual-role pages, mapped once; columns disjoint (`+0x000..0x01C`, `+0x200..0x4EC`, `+0x800..0x874`) | E9268 §5.2 [O] |
| `0xF3410000`, `0xF3820000`, `0xF3510000` | control page: stores `+0x158=1`, `+0x160/0x168/0x170`, and the `+0xA0/0xA8/0xAC/0xB0` group of `FUN_0076C2D6`, which is **read-modify-write only** (`ldr r4,[r2,#0xa0]; bic; orr; str`, no branch on the value) | §5.1 [O], measured first touch |
| `0xF3412000`, `0xF3823000`, `0xF382C000`, `0xF3833000` | unit pages: plain stores only (`str 0`, `str 0x80000000`, `str 1`); no read in the constructor | §5.2 [O] |

### 4.3 Needs a device contract, not plain storage

| Page | Contract issue | Evidence |
| --- | --- | --- |
| **`0xF3830000`** (and its CAM1 copy `0xF3930000`, CLV copy `0xF3C30000`) | `FUN_00262E34` writes `+0x880 = 0x10001`, `+0x800 = 1`, `+0x810 |= 1`, then spins: `do { } while (+0x810 & 1); … while (+0x810 & 0x10000);`. With plain storage the guest's own `1` persists and **the inner loop never exits** - the window wedges instead of fail-closing. A raw read of an unmapped page returns 0, which is why today's diagnostic passes through it. Minimal contract [A]: `+0x810` is a hardware-owned status word - reads return 0 and writes are discarded (logged once), the same shape as the ZPD `+0x904` rule of E9261; `+0x800` (start) and `+0x880` (clear) stay plain storage. Before implementing, run the `imm` sweep for `+0x810` to prove no other site expects a read-back. | Decompile quoted in §5.3 [O static]; measured single read at `0x00262E9A` in `cp-run-224` `[O]` |
| `CAM_INIT` null dereference (`DFAR 0`) | Not a window: the running task faults on address 0 after the AIF init. Either a page word that should be non-zero is read as 0, or a resource allocation failed earlier. Fails a fail-closed run as a CPU fault, not an MMIO stop. Needs its own diagnosis (fault PC, CAM_INIT entry) before the guest can be called live. | §2.3 klog [O]; cause open [U] |

Everything the **link** needs is already modelled: the DMAC (`0xF6780000`, bank A/B, W1C
`+0x58/+0xAC`, INTID 403), the doorbells (INTID 290/289 edge), the GPIO block, the PE
window and the typed transport [O E9240, E9246, E9254]. No new model is required for the
first publish.

### 4.4 Shared / aliased

* The three CAMTDL pairs (`0xF3A2Exxx`/`0xF382Exxx`, `0xF3A2Fxxx`/`0xF382Fxxx`,
  `0xF3A58xxx`/`0xF3858xxx`) are one storage behind two views **[I]** (E9272 §2.3,
  E9277 §5); pair 0 is implemented and measured (E9278 `cmp` empty), pairs 1 and 2 are not.
* The dual-role `0xF40A0000` / `0xF3C80000` are single pages, not pairs (E9268 §5.2).
* `0xF3C10000` is adjacent to the already-mapped `0xF3C11000` but is a **different page**:
  the port fields live at `+0x1000`, the unit control words at `+0x000`. Do not widen
  `cp-aif-family` to cover it.
* `0xF3581000` (`+0x1400/+0x1404`) is outside the two FOPD pages that `cp-aif-family` 8/9
  maps.

### 4.5 Tag summary

* [O]: the pages and 64 accesses of §2.2; the constructor call list and the store offsets
  of §3/§5; the `+0x810` poll; the CAM_INIT task identity.
* [I]: sibling-copy equivalence (CAM1/CLV), the aliasing rule, "plain storage is exact" for
  the RMW-only control pages.
* [A]: every "expected new stop" in §5; the `+0x810` contract; the staging below.
* [U]: the hardware meaning of every AIF word; what makes `+0x810` clear; which read feeds
  the CAM_INIT null deref; the pages past the 64-entry cap.

## 5. The next windows in measured order

Each window is one 4 KiB page, opt-in, default off, plain storage unless stated. The
"expected new stop" is the **first access in §2.2 that lands outside every page mapped so
far**, i.e. a prediction from the measured order *[A]*, not a run.

Recommended staging: one counted property `cp-aif-blocks=N` with a static base array in the
§3 order (the same shape as `cp-aif-family` / `cp-camtdl-ports` / `cp-tdlaif-ports`), staged
at least over the 13 new pages of W7-W19, plus a per-page exception only for the `+0x810`
family. That avoids a dozen booleans and keeps the fail-closed rule ("page N+1 does not
exist") mechanical.

### W1 - `0xF3A2F000` (group-1 AIF page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3A2F000`, 4 KiB |
| First access | write `+0x804 = 0x440`, PC `0x0054017C` |
| Evidence | E9277 §2-§6 [O static census]; E9269 §4 [O measured order]; E9277 §6.1 check 4 predicts the end state |
| Enabling | `cp-tdlaif-ports=2` (E9277 §6, in the working tree as E9279, **unrun**) |
| Expected new stop | read `0xF382F008 = 0`, PC `0x00B44894` if `cp-camtdl-ports=1`; write `0xF3A58804 = 0x440`, PC `0x0054017C` if `cp-camtdl-ports=2` |
| Risk | low; the only open point is the pair-1 alias rule (unmeasured) |
| Acceptance | exactly one `UNMAPPED` line, the predicted one; `--dump-mem 0xF3A2F000:0x1000` shows `+0x804=0x440, +0x808=0, +0x818=1, +0x828=1`; with both views dumped, `0xF3A2F000` and `0xF382F000` are byte-identical |

### W2 - `0xF382F000` (group-1 AIC page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF382F000`, 4 KiB |
| First access | read `+0x08 = 0`, PC `0x00B44894` (ports `0x1A/0x1B/0x0C/0x0D`) |
| Evidence | E9277 §2 [O port table rows]; E9268 §3.2 (the `0xB4486E` RMW) |
| Enabling | `cp-camtdl-ports=2` - **no new code**; the page is already the second element of `cp_camtdl_ports_bases` |
| Expected new stop | write `0xF3A58804 = 0x440`, PC `0x0054017C` (`[A]`) |
| Risk | low; composed end state `+0x08 = 0x00001111` [O computed] |
| Acceptance | one `UNMAPPED` line; page dump `+0x08 = 0x1111`; no `0xF382F` line |

### W3 - `0xF3A58000` (group-2 AIF page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3A58000`, 4 KiB |
| First access | write `+0x804 = 0x440`, PC `0x0054017C` |
| Evidence | E9264 §2 (the five `FUN_00540130` bases); E9269 §4 measured order; E9277 §8.8 marks the group-2 census **[I]**, so a short census (open + dump section + mode word) is required first |
| Enabling | `cp-tdlaif-ports=3` |
| Expected new stop | read `0xF3858008`, PC `0x00B44894` (`cp-camtdl-ports=2`) |
| Risk | medium: the page has no dedicated decompile yet; only the sibling pattern supports it |
| Acceptance | one `UNMAPPED` line; dump `+0x804=0x440, +0x808=0, +0x818=1, +0x828=1`; boottime through `tsk_init end` unchanged |

### W4 - `0xF3858000` (group-2 AIC page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3858000`, 4 KiB |
| First access | read `+0x08`, PC `0x00B44894` (ports 28/29/14/15) |
| Evidence | E9268 §2 [O] |
| Enabling | `cp-camtdl-ports=3` |
| Expected new stop | write `0xF40A0804 = 0x660`, PC `0x0054017C` (`[A]`) |
| Risk | low |

### W5 - `0xF40A0000` (G3 dual-role)

| Field | Value |
| --- | --- |
| Base / pages | `0xF40A0000`, 4 KiB |
| First access | write `+0x804 = 0x660`, then `+0x808` read, `+0x818/+0x828 = 1`, then `+0x08` RMW |
| Evidence | E9268 §5.2 [O]; E9269 §4 measured end state `+0x08=0x111111, +0x804=0x660, +0x818=1, +0x828=1` |
| Enabling | `cp-camtdl-ports=4` |
| Expected new stop | write `0xF3C80804 = 0x19E`, PC `0x0054017C` |
| Risk | low-medium (dual-role page mapped once) |

### W6 - `0xF3C80000` (G4 dual-role)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3C80000`, 4 KiB |
| First access | write `+0x804 = 0x19E`, then `+0x808` read, `+0x818/+0x828`, `+0x08` |
| Evidence | E9268 §5.2; E9269 §4 end state `+0x08=0x1101, +0x804=0x19E` |
| Enabling | `cp-camtdl-ports=5` |
| Expected new stop | write `0xF3410158 = 1`, PC `0x0076CA86` |
| Risk | low |

W1-W6 cover the TDL/AIC pages of E9277 §7's order; W2, W4-W6 need only a count increase,
so the only new code before W7 is the `cp-tdlaif-ports` family (E9279).

### W7 - `0xF3410000` (AIF unit-0 control page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3410000`, 4 KiB |
| First access | write `+0x158 = 1`, PC `0x0076CA86` (`str.w r5,[r4,#0x158]`) |
| Connected accesses | `+0xA0` RMW (`0x0076C33C`), `+0xA8` write, `+0xAC` RMW (`0x0076C352`), `+0xB0 = 0x40`, `+0x104/+0x154 = 0x80000000`, `+0x008 = 0x400`, `+0x000 = 0x1000` |
| Evidence | §5.1 decompile [O]; measured PCs from `cp-run-231`; owner is CAM_INIT (§2.3) |
| Enabling | new page in `cp-aif-blocks` |
| Expected new stop | write `0xF3412004 = 0`, PC `0x0076CFBA` |
| Risk | **medium**: the page has read-modify-write words (`+0xA0`, `+0xAC`) whose reset value is [U]; plain storage answers the guest's own composition (no branch on the value), but a hardware-set bit would be fabricated as 0. The measured diagnostic already passes through with 0-answers, so no spin is expected, but this is the first page where "plain storage" is a model choice rather than a measured minimum. |

### W8 - `0xF3412000` (AIF unit-0 `+0x2000` page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3412000`, 4 KiB |
| First access | write `+0x004 = 0`, PC `0x0076CFBA`; `+0x000 = 0`, then `+0x104/+0x154 = 0x80000000` on the control page |
| Evidence | measured list `cp-run-231` #26-29; the inline store at `0x76CFBA` is `str r2,[r0,r1]` with `r1 = 0x2004` [O] |
| Enabling | new page |
| Expected new stop | write `0xF3820158 = 1`, PC `0x0076C0EC` |
| Risk | low (plain stores) |

### W9 - `0xF3820000` (AIF unit-1 control page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3820000`, 4 KiB |
| First access | write `+0x158 = 1`, PC `0x0076C0EC` |
| Connected | `+0x160`, `+0x168`, `+0x170`, `+0xA0/A8/AC/B0` group, `+0x104/+0x154` |
| Evidence | §5 decompiles; measured `cp-run-231` #32-40 |
| Enabling | new page |
| Expected new stop | write `0xF382C014 = 1`, PC `0x0076C80E` |
| Risk | low-medium (same RMW class as W7) |

### W10 - `0xF382C000` (AIF unit-1 `+0xC000` page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF382C000`, 4 KiB |
| First access | write `+0x014 = 1`, PC `0x0076C80E` (`movw r0,#0xc014; str r2,[r1,r0]`) |
| Evidence | `FUN_0076C7EE` decompile [O]; measured `cp-run-231` #34 |
| Enabling | new page |
| Expected new stop | write `0xF3823004 = 0`, PC `0x0076D032` |
| Risk | low |

### W11 - `0xF3823000` (AIF unit-1 `+0x3000` page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3823000`, 4 KiB |
| First access | write `+0x004 = 0`, PC `0x0076D032`; `+0x000 = 0` |
| Evidence | measured `cp-run-231` #41-42; stores only [O] |
| Enabling | new page |
| Expected new stop | write `0xF3830158 = 1`, PC `0x0076CC02` |
| Risk | low |

### W12 - `0xF3830000` (AIF unit-2 control page) - **needs a contract**

| Field | Value |
| --- | --- |
| Base / pages | `0xF3830000`, 4 KiB |
| First access | write `+0x158 = 1`, PC `0x0076CC02` |
| Connected | `+0x464 = 1`, `+0x160`, `+0x168`, `+0x170`, `+0x1D8`, `+0x120 = 0x79`, `+0x0808/0x0880/0x0800/0x0810`, `+0x068/0x06C` |
| Evidence | §5.3 decompile [O]; measured `cp-run-224` #47-57 |
| Enabling | new page **with the `+0x810` exception** |
| Expected new stop | write `0xF3833004 = 0`, PC `0x0076D070` |
| Risk | **high if mapped as plain storage**: the `FUN_00262E34` poll never exits (see §4.3), so the run has no `UNMAPPED` line and no progress - a silent wedge that looks like a slow run. Map it only with the status-word rule, and prove the rule with a diagnostic before any fail-closed run. |
| Acceptance | diagnostic: exactly the measured non-zero words with `+0x810 = 0`; the run reaches a *later* first-unmapped address (not a stall); fail-closed: the predicted stop |

### W13 - `0xF3833000` (AIF unit-2 `+0x3000` page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3833000`, 4 KiB |
| First access | write `+0x004 = 0`, PC `0x0076D070`; `+0x000 = 0` |
| Evidence | `cp-run-224` #58-59 [O measured] |
| Enabling | new page |
| Expected new stop | write `0xF3510158 = 1`, PC `0x0076CA86` |
| Risk | low |

### W14 - `0xF3510000` (AIF unit-1 CAM1 control page)

| Field | Value |
| --- | --- |
| Base / pages | `0xF3510000`, 4 KiB (distinct from the mapped `0xF3511000` port page) |
| First access | write `+0x158 = 1`, PC `0x0076CA86` |
| Evidence | `cp-run-224` #62 [O measured]; `FUN_0076CA60` called with `0xF3510000` [O] |
| Enabling | new page |
| Expected new stop | write `0xF3920158 = 1`, PC `0x0076C0EC` (`[A]`) |
| Risk | low-medium; the `0xF3510000` and `0xF3511000` pages must not be confused |

### W15-W25 - the derived tail (CAM1 / CLV copies), measured-prefix order

These are **[A]** from the `FUN_0077311A` call list and the sibling constructors. They must
not be implemented before W1-W14 are measured; the first of them (W15) becomes the *measured*
stop of W14 and therefore a control in its own right.

| # | Page | First access (predicted) | Enabling | Risk |
| ---: | --- | --- | --- | --- |
| W15 | `0xF3920000` | write `+0x158 = 1`, `0x0076C0EC` | new | low-medium (RMW class) |
| W16 | `0xF392C000` | write `+0x014 = 1`, `0x0076C80E` | new | low |
| W17 | `0xF3923000` | write `+0x004 = 0`, `0x0076D032`-class | new | low |
| W18 | `0xF3930000` | write `+0x158 = 1`, `0x0076CC02`-class | new **+ `+0x810` contract** | high (same poll) |
| W19 | `0xF3933000` | write `+0x004 = 0` | new | low |
| W20 | `0xF3C10000` | write `+0x158 = 1`, `0x0076CA86`-class | new | low-medium |
| W21 | `0xF3C00000` | write `+0x008 = 8` and `+0x000 = 8` (`FUN_0076DE6E` third arg) | new | low |
| W22 | `0xF3C12000` | write `+0x004 = 0` (the unit `+0x2000` page) | **census first** | [U] page existence |
| W23 | `0xF3C20000` | write `+0x158 = 1` | new | low |
| W24 | `0xF3C30000` | write `+0x158 = 1` | new **+ `+0x810` contract** | high (same poll) |
| W25 | `0xF3581000` | write `+0x1400 = 1`, `+0x1404 = 0x460` (`FUN_0076E540`) | new | low |

W22 is marked **[U]**: the `+0x2000` page appeared for `0xF341` (W8) and `0xF382` (W11),
so the CLV unit-1 copy probably has one, but no measured or decompiled store names it yet.
The page journal of §8 settles it in one run.

## 6. The link-init path and the shortest route to a CP-side `cp-link` frame

### 6.1 What is already done before the current stop

[O boottime of `cp-run-231`, lines 9-17]:

```
0:  UIN B  PCIDMA_INIT
0:  UIN E  PCIDMA_INIT
0:  UIN B  PCIEIF_INIT
0: PCIeIF Trigger to other chip
0:  UIN E  PCIEIF_INIT
```

`PCIEIF_INIT` (`0x55E8B0`) has already built the ring contexts, attached and enabled INTID
290/289, opened DMAC channels 0/1, logged "to other chip", toggled the ring-back and sampled
`P17.2` - all **before** `tsk_init` and therefore before the AIF/CAM_INIT stop. The same init
(`0xBD23DA`) activates the ten pcie-if tasks, including the two send threads (`0xC4`/`0xC9` ->
`0x56016C(0/1)`), and the receive threads start once their contexts are ready
[O E9240 §1.6, §4].

The one gate is `snd_init_done` (`0x019CA570`): `P17.2` sampled 0, so the send threads block
in `0xBD2CFA`. Only an INTID 290 edge (the harness BELL) or `P17.2 = 1` sets it
[O E9240 §1.5]. E9254 §8.4 already measured that a BELL at 1.5 s sets the byte and logs
`PCIeIF Trigger from other chip` [O].

### 6.2 The dependency chain that remains

1. The guest must not stop or fault between the current boundary and steady state.
   Today: fail-closed stops at ~0.5 s at `0xF3A2F804`; diagnostic mode passes that point and
   later faults in **CAM_INIT** at `DFAR 0` (§2.3). Both must be resolved by the windows and
   (for the null deref) a separate diagnosis.
2. With the guest idle, deliver a BELL (ch 0 -> INTID 290) at >= 1.5 s (the 0.2 s delivery
   in E9254 does not set the byte; the GIC line is not configured yet).
3. The AP/peer must first have written a real request into the CP ring (`WRITE space
   CP_RING`, one 128 KiB page per part) - E9254 §3 owns the layout and the six refused
   words.
4. `snd_init_done = 1` releases the send threads; the receive thread dispatches the request
   and the reply leaves through a send queue [I from E9240 §3.4], whose bank-A DMAC copy
   `cp-dmac-model=on` publishes as `WRITE space AP` - the first **guest-driven** CP frame
   [O E9254 §5 for the hook; no receipt yet for a guest list].
5. The bank-B pull is the mirror (a peer `WRITE` into the shadow, read by a guest copy); it
   is downstream and can be deferred.

### 6.3 Shortest path A (fidelity, recommended for the milestone)

1. W1-W6: finish the TDL/AIC counted pages (`cp-tdlaif-ports=3`, `cp-camtdl-ports=5`). Stop
   moves to `0xF3410158`.
2. Add the bounded page journal of §8 and run one diagnostic; it yields the measured order
   for W7-W25 and the true tail, replacing the 64-entry cap.
3. W7-W14 measured one at a time (W12 only with the `+0x810` contract).
4. Stop adding windows as soon as a diagnostic shows the guest idle with no new first touch
   for a bounded wall window (e.g. 20 s) and `tsk_init end` + the CAM init strings present.
5. Run the existing `--cp-dmac-model --cp-link` with the peer that handshakes, writes a
   CP_RING descriptor and BELLs at 1.5 s. The acceptance is a `WRITE` line from the model
   (`WRITE #... space AP`) whose parts are the guest's bank-A descriptor, plus
   `snd_init_done = 1` in a guest dump - not a status bit alone [O rule of E9254].

### 6.4 Shortest path B (observation, run first, no new windows)

`--mmio-stop off` with the E9269 set and the E9254 host peer (HELLO, the four-part
`WRITE space CP_RING`, two `READ_REQ`, and `BELL` ch 0 at 1.5 s). That run already reached
the guest: `snd_init_done = 1` and `PCIeIF Trigger from other chip` in the boottime
[O E9254 §8.4]. What is new here is only the observation of what the released send threads
do next. It needs no machine change and answers the decisive question cheaply: **does
CAM_INIT's fault prevent the send threads from publishing?** If a `WRITE space AP` appears,
the seam is proven and path A only has to reproduce it under fail-closed rules. If nothing
appears, the block is either CAM_INIT liveness or the request layout, and path A's windows
would not have helped. Path B is an observation under a documented zero-answer policy, not a
compatibility claim, and its receipt must say so.

### 6.5 What can be deferred

* `0xF5801000`, `0xF5807000`, `0xF5808000..0xF580FFFF` (E9260 §9.1/§9.3) - not on the
  measured path.
* The meaning of every AIF word, the descriptors, AIF transfers and interrupts.
* The hardware proof of the `0x200000` alias and the CLV/CAM1 sibling equivalence.
* The bank-B direction, `CP_POOL` naming (E9255 §10.4), the AP machine and any camera
  pipeline.
* The full two-machine run: the CP closes at ~0.5 s while the AP issues its first bank-A
  publish only after its ~35 s boot window (E9255 §6, §13), so a live `--side both` needs a
  CP that idles for 35+ s - a much stronger liveness requirement than the 1.5 s BELL. Do not
  schedule it before path A is stable.

## 7. Open questions

1. **CAM_INIT `DFAR 0`** - which page read feeds the null pointer, and is it a page word or a
   failed allocation? Until answered, "the guest is live" is not claimable even with all
   pages mapped.
2. **`+0x810` semantics** - is the word hardware-owned (reads 0, writes ignored), or does
   the guest expect a read-back after the start write? A static `imm` sweep of `+0x810`
   settles the second half.
3. **The pages past the 64-entry cap** - W15-W25 are derived; only a journal measures them.
4. **Sibling equivalence** - the CAM1/CLV copies are assumed to have the same offset set;
   no sibling dump exists.
5. **The `+0x2000` page of the CLV unit 1** (W22) - existence unproven.
6. **Timing** - the whole path assumes the timer-IRQ configuration is the stable one
   (E9228 §7); the default configuration is host-scheduling dependent.

## 8. Instruments needed (owner-side, not part of this record)

1. **Page journal**: extend the machine's first-unmapped logger to a distinct-4 KiB-page
   journal with a budget of at least 256 entries (address, first dir, first PC, count),
   independent of the 64-address list. This is the single change that turns the tail from
   `[A]` into `[O]`.
2. **Hang detector**: the journal plus a "no new page and no boottime growth for N seconds"
   rule, because the `+0x810` wedge produces no `UNMAPPED` line.
3. **CAM_INIT fault PC**: the exception monitor prints only DFSR/DFAR. A bounded
   `-d guest_errors` or a monitor register dump at the fault (no stepping) is needed to name
   the faulting instruction.

## 9. Exact commands and inputs

The five preloads and the backup are the same in every CP command (identities in §1). The
QEMU binary must be the snapshot that carries the property being exercised - the E9278
snapshot is `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-76b2c756`; W1 needs the
E9279 binary with `cp-tdlaif-ports`, and W7 needs a binary with the new page property.

```sh
# W1/W2 control pair (once cp-tdlaif-ports exists; E9277 §6.1 checks 1-2)
QBIN=$PWD/artifacts/a6700-boot/qemu-snapshots/<snapshot-with-cp-tdlaif-ports> \
$HOME/qemu-a6700-build/venv/bin/python -m tools.research.a6700_cp_run \
  artifacts/a6700-boot/cp-run-<n>-tdlaif2-camtdl1 \
  --loader-exec --pcie-ep-respond --cp-timer-irq --cp-dma-window \
  --cp-aif-window --cp-aif-window2 --cp-aif-family 9 --cp-f348-window \
  --cp-zpd-window --cp-camtdl-window --cp-tdlaif-ports 2 --cp-camtdl-ports 1 \
  --cores 4 --timeout 40 --no-hmp-sample \
  --backup artifacts/a6700-boot/analysis/cp-preload-smoke/Backup-mapB.bin \
  --preload 0x9a08e00=artifacts/a6700-boot/cp-fw/DmmCfg.bin \
  --preload 0xfe040050=artifacts/a6700-boot/analysis/cp-loader-exec/rec-table.bin \
  --preload 0xfe048800=artifacts/a6700-boot/analysis/cp-loader-exec/bksb.bin \
  --preload 0xfe049000=artifacts/a6700-boot/cp-fw/loader_spi.bin \
  --preload 0xfe080000=artifacts/a6700-boot/cp-fw/MIS.bin
# increment --cp-camtdl-ports to 2/3/4/5 for W2/W4/W5/W6 (each leaves the stop at the
# next measured page of §2.2)

# diagnostic with page dumps (add one --dump-mem per mapped page)
#   --mmio-stop off --timeout 45 --dump-klog --dump-after 20 \
#   --dump-mem 0xF3A2F000:0x1000:tdlaif1 --dump-mem 0xF382F000:0x1000:camtdl1 \
#   --dump-mem 0xF3A58000:0x1000:tdlaif2 --dump-mem 0xF3858000:0x1000:camtdl2
```

```sh
# receipt analysis (read-only, git-ignored helper)
P=$HOME/qemu-a6700-build/venv/bin/python
S=artifacts/a6700-boot/analysis/cp-boot-windows/cp_boot_windows.py
$P $S pages artifacts/a6700-boot/cp-run-231-alias-diag/stderr.log --top 45
$P $S pages artifacts/a6700-boot/cp-run-224-camtdl-ports-n5-diag/stderr.log --top 45
$P $S around 0x76ca86 --after 0x8          # str.w r5,[r4,#0x158]
$P $S around 0x76c33c --after 0x20         # RMW of +0xa0/+0xac, no branch on the value

# image identity and conversion
shasum -a 256 artifacts/a6700-boot/cp-fw/cpapp-b.bin
$P -m tools.research.a6700_address_map convert --program cpapp-b.bin --from ghidra --value 0x76ca86
```

Ghidra (read-only): `get_functions` / `force_decompile` for `0x77311a` (the constructor),
`0x262e34` (the poll), `0x76c2d6` (the RMW), `0x76ca60`, `0x76c0b2`, `0x76c7ee`,
`0x76cd46`, `0x76cbf4`, `0x76daea`, `0x76cb8a`, `0x76d188`, `0x76d1b4`, `0x76e540`,
`program=cpapp-b.bin`. No rename, no re-analyze, no save.

## 10. Ordered next actions

1. **Land and run E9279** (`cp-tdlaif-ports`): the control `N=0` plus `(2,1)` and `(2,2)`;
   acceptance per E9277 §6.1 (one `UNMAPPED` line, byte-identical pair dumps, boottime
   through `tsk_init end` unchanged).
2. **W3 census**: the group-2 AIF page's open + dump section, then `(3,2)`.
3. **Page journal** (instrument 1) and one diagnostic at `(3,5)`; record the measured order
   for W7-W25 and the tail.
4. **W7-W11, W13, W14** one at a time (plain pages).
5. **W12 contract** (`+0x810`), diagnostic first, then fail-closed; then W18 and W24 by the
   same rule.
6. **Path B** (diagnostic bell + peer CP_RING write at 1.5 s) as soon as W6 is in: it is the
   cheapest evidence for or against "the send threads publish", independent of W7-W25.
7. **CAM_INIT null-deref diagnosis** (instrument 3) before claiming a live guest.
8. Only then a fail-closed run with `--cp-dmac-model --cp-link` and the 1.5 s BELL, and only
   after that a `--side both` plan.

Nothing in this record is a run, a boot, or a publish. The stop of §2.1 is the last measured
one; every stop in §5 is a prediction from the measured order and must be replaced by its
own receipt.

## 11. Path B run (section 6.4): does the CAM_INIT fault block the send threads?

**Scope note.** Sections 0-10 above are the static record and are unchanged. Section 11 is
the only part of this record that reports QEMU runs: two runs of the E9254 host peer shape,
plus one no-peer control. No build, no code, machine, runner, test or shared-document edit,
no `knowledge_map build`, no `render_research_status --write`, no new evidence number.
Labels: **[O]** measured in a receipt, **[I]** inference, **[U]** unknown.

**Result.** The bell reaches the guest and releases the CP send threads, which then issue
bank-A lists; the same CAM_INIT data abort is present with and without the bell. **Whether the
send threads run past the fault is [U] from these receipts**: no log line is ordered against
the fault. The publish that would make "they publish" observable never reaches the link, and
the cause is a wiring gap in the working-tree source (section 11.4, **[O]** source, **[I]** for
the runtime effect). No link frame from the guest is claimed.

### 11.1 Commands, identities and run dirs

- Binary: `artifacts/a6700-boot/qemu-snapshots/qemu-system-aarch64-e0b054f9`, SHA-256
  `e0b054f9704bc1c6bc38eabfd5e6ac09f903147548562ce5b16330a38c7d12e0` (= `summary.json`
  `qemu_sha256` in both run dirs). `bf959792` (newer) also carries the counted families and
  `cp-link` strings but was **not run**. Image `cpapp-b.bin` `61b7fe5c…23559`, the five preloads
  and `Backup-mapB.bin` are those of section 9.
- Flags, both runs (`QBIN=<binary> $HOME/qemu-a6700-build/venv/bin/python -m
  tools.research.a6700_cp_run <rundir> …`): `--loader-exec --pcie-ep-respond --cp-timer-irq
  --cp-dma-window --cp-aif-window --cp-aif-family 9 --cp-f348-window --cp-zpd-window
  --cp-camtdl-window --cp-tdlaif-ports 3 --cp-camtdl-ports 5 --cp-dmac-model --cp-link <SOCK>
  --cores 4 --timeout 40 --no-hmp-sample --mmio-stop off --dump-klog --dump-after 20
  --dump-mem 0x019CA560:0x20:cp-link-state`, plus the five `--preload` and `--backup`.
  The E9269 name `--cp-tdlaif-window` is not a runner flag; `--cp-tdlaif-ports 3` maps the same
  group (E9264/E9277 order) and is the counted form.
- Peer (run first, fresh socket `$TMPDIR/a6700-cp-link-pathb.sock`): `peer_cp.py --socket
  <SOCK> --timeout 120 --connect-timeout 40 --probe bell --bell-delay 1.5 --receipt
  artifacts/a6700-boot/analysis/a6700-cp-link/receipt-pathb.json`.
- `artifacts/a6700-boot/cp-run-260-pathb` (bell): exit 0, `verdict exited`. The runner's
  summary stop is the fail-closed read `0xf3511008` (page of `--cp-aif-window2`, not enabled),
  logged as `UNMAPPED read` and passed under `--mmio-stop off` **[O]**.
- `artifacts/a6700-boot/cp-run-261-pathb-ctl` (control): identical flags, **no peer attached**
  (no HELLO, no BELL) **[O]**. Its socket was `$TMPDIR/a6700-cp-link-pathb-ctl.sock`.
- The runner's captured stdout is `artifacts/a6700-boot/cp-run-260-pathb.run.out` and
  `cp-run-261-pathb-ctl.run.out`, outside the run dirs.

### 11.2 Link, bell and snd_init_done [O]

| Evidence (bell run `cp-run-260-pathb` / control `cp-run-261-pathb-ctl`) | Bell | Control |
| --- | --- | --- |
| `stderr.log` line 4-5: `sending HELLO (CP role, max payload 4096)`, `handshake open (AP role…)` | yes | no |
| `stderr.log` line 451: `a6700-cp-link: BELL ch 0 -> INTID 290 (GIC input line 258), edge` | yes | no |
| Peer receipt: HELLO ok, `bell {ch 0, kind EDGE, delay_s 1.5}`, `closed by peer` | yes | n/a |
| `cp-link-state.bin` `0x019CA560..0x019CA57F` (words) | `00000000 00000049 0000004b 0000004c \| 00000001 016adf80 00000400 0000004c` | `… \| 00000000 016adf80 00000400 0000004c` |
| `0x019CA570` (`snd_init_done`) | **1** | **0** |
| `boottime.strings.txt` line 16: `PCIeIF Trigger to other chip` (PCIEIF_INIT) | yes | yes |
| `boottime.strings.txt` line 91: `PCIeIF Trigger from other chip` (the INTID 290 handler) | yes | no |
| `stderr.log` `issue bank A q 0` / `done bank A q 0: 3 entries, 40 bytes` | 10 / 10 (from line 454) | 0 / 0 |

The dump row matches E9254 section 8.4 for the bell run. The peer clock (`delay_s 1.5`) is
the peer's own; the QEMU-side bell is logged at stderr line 451 with no timestamp.

### 11.3 CAM_INIT fault and its context [O]

Both runs (`klog.strings.txt` lines 45-49; control identical in task and abort words):

```
[current task]
cpu: 3, Task Context,
Running Task: CAM_INIT (tid:0x0000009a)
Stack: 0x00002000 @ 0x02c48000
[Exception Syndrome]
cause: 4(data abort)
translation fault, page (DFSR: 0x00000807, DFAR: 0x00000000)
```

The bell run's klog register dump (`klog.strings.txt`) gives `pc: 0x0044c536  lr: 0x0044c51d
sp: 0x02c49ed8` with `Mode: SYS`; it is the monitor's register dump, so treating its pc as the
faulting PC is **[I]**. Boot-log order: `tsk_init end` (boottime line 87), then `ADAM_BOOT`
and `Snapshot Debug Image Saved` (bell run lines 92-93), `Entering Exception Monitor` (control
line 93, bell line 94), and `Exception detected from other core` on CPUs 0, 3 and 1 (bell lines
95-97). The fault is the same CAM_INIT, cpu 3, DFAR 0 that E9280 section 2.3 records for the
measured `cp-run-231`.

**Timing relative to the bell [O]**: in the bell run the bell handler (boottime line 91) is
logged before `ADAM_BOOT` and the monitor (lines 92-94). The control shows the same fault
with no bell. **Not recorded [U]**: whether the 10 bank-A issues happened before or after the
fault. The stderr has no timestamps and the klog is dumped once, at 20 s.

### 11.4 Why no bank-A frame appears [O] source, [I] runtime effect

- `sony-a6700-cp.c:2184` `cp_link_chardev_create` sets `l->dmac = dmac`, but **no statement
  assigns `CpDmac.link`** (the field at line 927; `grep` for `dmac->link` and `->link =`
  returns nothing). The copy path tests `s->link` (lines 1186 and 1244), which therefore stays
  NULL, so `cp_link_publish` is never called.
- The runtime evidence agrees: the link was open and ready (the peer closes only after the
  bell, and QEMU logs `chardev closed` at stderr line 532, after the copies), yet the bell run
  has no `bank-A publish`, no `WRITE #`, no `link refused` and no part line **[O]**. The
  binary carries the publish strings, so the silence is the wiring, not a missing binary
  feature **[I]**. The missing assignment is established by reading the source only; the
  binary was not disassembled to confirm it.
- Consequence: section 6.4's acceptance ("a `WRITE space AP` appears") cannot be observed with
  the current wiring, so Path B cannot answer "publish" yet. The wiring fix is a source change
  (set `dmac->link` in `cp_link_chardev_create`) and was **not** made here.

### 11.5 Answer to the Path B question

**Do the send threads run past the CAM_INIT fault? Not established [U].**

- Yes, measured: the bell releases the send threads (`snd_init_done` 0 -> 1) and they issue
  bank-A lists afterwards (10 issues, stderr line 454 onward); with no bell there are none
  (control) **[O]**.
- Yes, measured: the CAM_INIT data abort (DFAR 0, DFSR 0x807) is present with and without the
  bell, so it is not caused by the link **[O]**.
- Not measured: the order of those issues against the abort. The monitor reports the other
  cores (0, 1, 3) as stopped (lines 95-97); if the threads ran on one of them, the issues would
  precede the abort. That is the one hypothesis these logs can test **[I]**.

**Blocked-or-not verdict:** no. This run cannot say the fault blocks the threads, and it
cannot say the threads are not blocked. If the fault were to block them, its context is the
CAM_INIT task above (tid 0x9a, cpu 3, data abort, translation fault on page, DFAR 0), and that
would be the next boundary.

### 11.6 What settles it

1. Wire `dmac->link` in `cp_link_chardev_create` (source change, separate record), then one
   bell run: a `WRITE #... to the peer` line would make the send threads observable.
2. Add an ordering stamp (QEMU virtual-clock time or a sequence number) to the bell, the
   bank-A issue and the monitor entry, or dump klog at a sweep of times and count issues per
   dump. Either orders the issues against the abort.
3. Only then state whether the send threads run past the fault. No link frame from the guest
   is claimed by this section.
